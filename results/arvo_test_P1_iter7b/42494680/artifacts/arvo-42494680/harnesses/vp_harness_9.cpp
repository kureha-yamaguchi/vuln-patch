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

// H5: drive PLYReader::read into vertexBeginCallback / vertexScalarPropertyCallback
// via a vertex element carrying color (rgb/alpha) and a list property. The vertex
// count N and the following data payload are carved from the fuzz bytes, so the
// number of vertex records can disagree with the declared count and the property
// offsets can push writes past the resized cloud_->data buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the declared vertex count from the first bytes. Give the fuzzer the
    // whole range (do not clamp to "safe" small values); the library sizes
    // cloud_->data from this N via resize in the vertex begin callback.
    unsigned int N =
        (static_cast<unsigned int>(data[0])) |
        (static_cast<unsigned int>(data[1]) << 8) |
        (static_cast<unsigned int>(data[2]) << 16) |
        (static_cast<unsigned int>(data[3]) << 24);
    // Keep the resize from itself exhausting memory before the interesting copy;
    // the overflow we chase is offset/mismatch based, not size based.
    N %= 65536u;

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Build the container in the harness: a well-formed ASCII PLY header whose
    // vertex element carries color and a list property, so the vertex callbacks
    // compute offsets within point_step and write at
    // cloud_->data[vertex_count_ * point_step + vertex_offset_before_].
    std::string content;
    content.reserve(payload_size + 256);
    content += "ply\n";
    content += "format ascii 1.0\n";
    content += "element vertex ";
    content += std::to_string(N);
    content += "\n";
    content += "property float x\n";
    content += "property float y\n";
    content += "property float z\n";
    content += "property uchar red\n";
    content += "property uchar green\n";
    content += "property uchar blue\n";
    content += "property uchar alpha\n";
    content += "property list uchar float extra\n";
    content += "end_header\n";
    // The fuzzer owns the vertex records; mutations vary how many records appear
    // vs the declared N and what the list sizes are.
    content.append(reinterpret_cast<const char *>(payload), payload_size);

    // Write to a uniquely-named temp file. Use a std::string path and pass its
    // c_str() so the library always receives a valid NUL-terminated string.
    std::string filename = "/tmp/ply_h5_fuzz." + std::to_string(getpid());

    FILE *fp = std::fopen(filename.c_str(), "wb");
    if (!fp)
        return 0;
    if (!content.empty())
        std::fwrite(content.data(), 1, content.size(), fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        // Drive into the region: this exercises the vertex begin / scalar
        // property callbacks (via the color + list property element) before the
        // range_grid post-processing that hosts the known crash.
        reader.read(filename, cloud_blob);
    }

    unlink(filename.c_str());
    return 0;
}