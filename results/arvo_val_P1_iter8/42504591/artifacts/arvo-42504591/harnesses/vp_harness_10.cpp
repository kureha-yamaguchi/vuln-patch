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

#include <Eigen/Core>
#include <Eigen/Geometry>

// Expose the protected parse()/readHeader() members via a subclass so we can
// drive the lower-level public-ish entry point directly (route H4), which the
// reference harness (reader.read) never calls.
class ExposedPLYReader : public pcl::PLYReader {
public:
    using pcl::PLYReader::parse;
    using pcl::PLYReader::readHeader;
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Keep the reference harness's exact byte-to-API mapping: write the raw
    // (data,size) bytes verbatim to a temp file, no prefix, no re-encoding.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // ---- NEW ROUTE: drive PLYReader::parse() / readHeader() directly ----
    // readHeader() internally sets cloud_ = &cloud, allocates range_grid_, and
    // calls parse() which installs the scalar-property callbacks that feed the
    // vertexScalarPropertyCallback memcpy. We first run readHeader to establish
    // the parser state (vertex_count_, vertex_offset_before_, cloud_ sizing from
    // the declared 'element vertex N'), then invoke parse() a second time to
    // exercise the re-entrant / standalone parse entry point (H4) that no
    // accepted harness reaches.
    {
        ExposedPLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        try {
            // This drives parse() internally (route into the region) and sizes
            // cloud_->data from the unvalidated header vertex count.
            reader.readHeader(filename, cloud_blob, origin, orientation,
                              ply_version, data_type, data_idx, 0);
        } catch (...) {
            unlink(filename);
            return 0;
        }

        try {
            // Direct, re-entrant invocation of the lower-level parse() entry
            // point on the same bytes. With cloud_ already pointing at
            // cloud_blob and offsets initialised, this re-runs the element /
            // property iteration and the scalar-property callbacks against a
            // buffer sized from the previously-declared (possibly mismatched)
            // vertex count -- the H4 divergence site.
            reader.parse(filename);
        } catch (...) {
            unlink(filename);
            return 0;
        }
    }

    // ---- ANCHOR: also run the reference read() path so the PoC still reaches
    // the known crash site along the originally-seeded route on the vulnerable
    // build (and so the fuzzer keeps the seed productive on the fixed build). ----
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        try {
            reader.read(filename, cloud_blob);
        } catch (...) {
            unlink(filename);
            return 0;
        }
    }

    unlink(filename);
    return 0;
}