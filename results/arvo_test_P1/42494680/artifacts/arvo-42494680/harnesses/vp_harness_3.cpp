#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

// Route into pcl::PLYReader::read via the higher-level readHeader + read
// path and the PolygonMesh entry point, which the generic reference harness
// does not exercise. Same byte-to-file mapping as the reference harness so
// the recorded PoC remains a valid seed; we diverge by calling sibling
// public entry points (readHeader, read with offset, PolygonMesh read)
// before/around the anchored read() that reproduces the known fault.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // --- New route 1: drive the header parser directly via readHeader(). ---
    // This is a distinct public entry point into the PLY parsing region
    // that the reference harness never calls. It parses the same bytes
    // that caused the overflow, potentially exposing sibling faults in the
    // header-driven element/property sizing logic.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        try {
            reader.readHeader(filename, cloud_blob, origin, orientation,
                              ply_version, data_type, data_idx);
        } catch (...) {
        }

        // Metamorphic/consistency oracle: if the header parse claimed a
        // non-empty cloud, the declared per-point stride (point_step) must be
        // consistent with the sum over fields; a width/height that overflows
        // the allocatable data region is a header-sizing bug of the same
        // family as the reported overflow. We only check a basic invariant
        // that is true for any correct implementation.
        if (cloud_blob.point_step != 0 && cloud_blob.width != 0 &&
            cloud_blob.height != 0) {
            // point_step * width * height should not silently wrap to a value
            // smaller than any single component.
            std::uint64_t total =
                static_cast<std::uint64_t>(cloud_blob.point_step) *
                static_cast<std::uint64_t>(cloud_blob.width) *
                static_cast<std::uint64_t>(cloud_blob.height);
            std::uint64_t stride =
                static_cast<std::uint64_t>(cloud_blob.point_step);
            if (total != 0 && total < stride) {
                fprintf(stderr,
                        "[oracle:ply-stride] total data size wrapped below "
                        "point_step (point_step=%u width=%u height=%u)\n",
                        cloud_blob.point_step, cloud_blob.width,
                        cloud_blob.height);
                std::abort();
            }
        }
    }

    // --- New route 2: PolygonMesh read path, another public entry point. ---
    // read(const std::string&, pcl::PolygonMesh&, ...) ultimately drives the
    // same low-level PLYReader::read machinery via a different top-level API,
    // exercising the parser under a different consumer/conversion path.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        try {
            reader.read(filename, mesh, origin, orientation, ply_version);
        } catch (...) {
        }
    }

    // --- Anchor: reproduce the known route into PLYReader::read with an
    // explicit offset argument, which the reference harness does not pass. ---
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        try {
            reader.read(filename, cloud_blob, origin, orientation,
                        ply_version, 0);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}