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

// H5: drive PLYReader::read with a vertex element carrying many / duplicate /
// color / list properties so that vertexBeginCallback / vertexScalarPropertyCallback
// write at cloud_->data[vertex_count_ * point_step + vertex_offset_before_] with a
// point_step / offset layout that may not match the resized buffer.
//
// Container is built in the harness: fixed magic/version/header that selects the
// vertex-with-color-and-list dialect, and the fuzz bytes are spliced into the
// controlling fields (vertex count N and the per-vertex data payload).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve a vertex count N from the first bytes, un-clamped over a wide range.
    // Give the fuzzer full control so declared-count != actual-records can happen.
    uint32_t n = (uint32_t)data[0]
               | ((uint32_t)data[1] << 8)
               | ((uint32_t)data[2] << 16);
    // Keep it bounded enough to stay fast but still allow big mismatches.
    n %= 65536u;

    const uint8_t *payload = data + 3;
    size_t payload_size = size - 3;

    // Build the PLY header that forces the vertex-with-color-and-list dialect.
    std::string buf;
    buf.reserve(payload_size + 256);
    buf += "ply\n";
    buf += "format ascii 1.0\n";
    {
        char line[64];
        std::snprintf(line, sizeof(line), "element vertex %u\n", (unsigned)n);
        buf += line;
    }
    buf += "property float x\n";
    buf += "property float y\n";
    buf += "property float z\n";
    buf += "property uchar red\n";
    buf += "property uchar green\n";
    buf += "property uchar blue\n";
    buf += "property uchar alpha\n";
    buf += "property list uchar float extra\n";
    buf += "end_header\n";

    // Splice the fuzz bytes directly as the vertex data payload (ascii body).
    buf.append(reinterpret_cast<const char *>(payload), payload_size);

    // Write to a temp file (library wants a path).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/ply_h5_%d", (int)getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(buf.data(), 1, buf.size(), fp);
    std::fclose(fp);

    // Drive the real public API into the touched region.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;

        // Full read overload: exercises header parse + vertex callbacks +
        // range_grid post-processing with our custom vertex layout.
        try {
            reader.read(std::string(filename), cloud_blob, origin, orientation, ply_version);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}