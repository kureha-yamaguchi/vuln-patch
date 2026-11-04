#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// NEW ROUTE:
// Instead of the generic PLYReader::read(), this harness drives the same
// PLY bytes through pcl::PLYReader::readHeader(...) directly — a distinct
// public entry point that no accepted harness calls. readHeader() allocates
// range_grid_, sets cloud_ and invokes parse(), which runs the full header
// grammar including scalarPropertyDefinitionCallback -> amendProperty.
// After the header route, we also exercise the high-level PolygonMesh
// read path as a sibling consumer of the parsed state, giving the fuzzer a
// second, re-entrant drive through the region on the fixed build.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Write the fuzz payload verbatim to a temp file (same bytes-to-API
    // mapping as the reference harness: no length prefix, no re-encoding).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // ROUTE 1: readHeader() — distinct public entry point into the region.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        const int offset = 0;

        // This drives parse() -> parse_scalar_property_definition ->
        // scalarPropertyDefinitionCallback -> amendProperty with the fuzzed
        // header, exactly through the touched region but via a path the
        // generic read() harness does not take.
        int ret = reader.readHeader (fname, cloud, origin, orientation,
                                     ply_version, data_type, data_idx, offset);

        // Oracle: a successfully parsed header must leave consistent
        // bookkeeping. row_step is defined as point_step * width inside
        // readHeader; if that invariant is violated for a header the library
        // accepted, the parsed field/offset state is corrupt — a symptom of
        // the same amendProperty mis-tracking that the fix only partially
        // addressed.
        if (ret == 0 && cloud.width != 0 && cloud.point_step != 0)
        {
            if (cloud.row_step != cloud.point_step * cloud.width)
            {
                fprintf(stderr,
                        "[oracle:row_step] row_step (%u) != point_step (%u) * width (%u)\n",
                        cloud.row_step, cloud.point_step, cloud.width);
                std::abort();
            }
            // Each declared field's offset must lie within a single point.
            for (const auto &f : cloud.fields)
            {
                if (f.offset > cloud.point_step)
                {
                    fprintf(stderr,
                            "[oracle:field_offset] field '%s' offset %u exceeds point_step %u\n",
                            f.name.c_str(), f.offset, cloud.point_step);
                    std::abort();
                }
            }
        }
    }

    // ROUTE 2: re-entrant drive of the same bytes through the high-level
    // polygon-mesh reader (a second PLYReader instance / parse invocation).
    // On the fixed build this runs after route 1 and lets the fuzzer explore
    // the mesh consumer path around the same parsed state.
    {
        pcl::PLYReader reader2;
        pcl::PolygonMesh mesh;
        reader2.read (fname, mesh);
    }

    unlink(filename);
    return 0;
}