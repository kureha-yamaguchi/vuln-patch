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

#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve the input exactly as the reference harness does: the whole buffer
    // is the PLY file content, written verbatim to a temp file. No re-encoding,
    // so the recorded PoC stays a valid seed.
    if (size == 0)
        return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, 1, size, fp);
    fclose(fp);

    // NEW ROUTE: drive the same bytes through PLYReader::readHeader directly.
    // This is the exact frame named at #11 in the crash stack, reached here via
    // a different public entry point than PLYReader::read (which the existing
    // harnesses use). readHeader -> parse -> parse_scalar_property ->
    // vertexScalarPropertyCallback is the same vulnerable call graph, but the
    // route in differs, exercising the header-only parse path where the mismatch
    // between declared property count and the allocated cloud_->data buffer is
    // first established.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        // readHeader is the sibling entry point; parsing the header alone is
        // enough to walk the scalar-property callbacks that perform the
        // unchecked memcpy into cloud_->data.
        reader.readHeader(filename, cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx, 0);

        // Metamorphic / consistency oracle on the header result: if the header
        // parse "succeeded" and declared a point_step and width, then row_step
        // must equal point_step * width (the invariant readHeader itself sets).
        // A correct implementation that accepted the header cannot leave these
        // inconsistent. Report a genuine disagreement; this catches a fix that
        // merely masks the overflow symptom while leaving the size bookkeeping
        // self-contradictory.
        if (cloud_blob.point_step != 0 && cloud_blob.width != 0) {
            std::uint64_t expected =
                static_cast<std::uint64_t>(cloud_blob.point_step) *
                static_cast<std::uint64_t>(cloud_blob.width);
            if (static_cast<std::uint64_t>(cloud_blob.row_step) != expected) {
                fprintf(stderr,
                        "[oracle:row_step] row_step=%u but point_step*width=%llu\n",
                        cloud_blob.row_step,
                        (unsigned long long) expected);
                std::abort();
            }
        }
    }

    // Also exercise the full read() path on the same bytes so that, on a fixed
    // build where the overflow is gone, the fuzzer can continue exploring the
    // deeper body-parsing code from this seed. Uses a fresh reader/cloud so
    // state from readHeader does not leak in.
    {
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read(filename, cloud_blob2);
    }

    unlink(filename);
    return 0;
}