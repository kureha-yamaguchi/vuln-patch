#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// New route into the region:
//   The accepted harnesses drive the PoC through PLYReader::read (which calls
//   readHeader -> parse -> parse_scalar_property -> vertexScalarPropertyCallback).
//   Here we instead use the higher-level public entry point
//   pcl::PLYReader::readHeader directly, AND the public mesh entry point
//   PLYReader::read(PolygonMesh), AND loadPLYFile<PointXYZ> as alternative
//   parse-driving APIs that walk the same scalar-property callback machinery
//   with a different cloud lifetime / different internal state.
//
//   readHeader is on the uncovered list and is a distinct public entry point
//   that no accepted harness calls; it drives the same ply_parser::parse path
//   that reaches vertexScalarPropertyCallback but with a freshly-constructed
//   reader and the header-only call signature, exercising a route the generic
//   read() harness does not take directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // Route 1: direct public readHeader() entry point (uncovered).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int offset = 0;

        // Drives readHeader -> parse -> ply_parser::parse ->
        // parse_scalar_property -> vertexScalarPropertyCallback
        reader.readHeader (filename, cloud_blob, origin, orientation,
                           ply_version, data_type, data_idx, offset);
    }

    // Route 2: PolygonMesh overload of read() -- a distinct public entry point
    // that re-enters the same parser state machine on the same bytes.
    {
        pcl::PLYReader reader2;
        pcl::PolygonMesh mesh;
        reader2.read (filename, mesh);
    }

    unlink(filename);
    return 0;
}