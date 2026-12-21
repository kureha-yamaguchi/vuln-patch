#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

namespace {

void appendBE32(std::string& out, uint32_t value) {
    out.push_back(static_cast<char>(value >> 24));
    out.push_back(static_cast<char>(value >> 16));
    out.push_back(static_cast<char>(value >> 8));
    out.push_back(static_cast<char>(value));
}

bool writeFile(const char* filename, const char* bytes, size_t size) {
    FILE* fp = std::fopen(filename, "wb");
    if (!fp)
        return false;
    const bool written = std::fwrite(bytes, 1, size, fp) == size;
    std::fclose(fp);
    return written;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8 || size > (1u << 20))
        return 0;

    // Keep the index as an unrestricted, big-endian signed-int bit pattern.
    // The declared vertex count is deliberately independent of that index.
    const uint32_t first_index =
        (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
        (uint32_t(data[2]) << 8) | uint32_t(data[3]);
    const unsigned vertices = 1u + (data[4] & 3u);
    const unsigned cells = 1u + (data[5] & 3u);
    const bool intensity = (data[6] & 1u) != 0;
    const bool red = (data[6] & 2u) != 0;

    std::string ply =
        "ply\n"
        "format binary_big_endian 1.0\n"
        "obj_info num_cols " + std::to_string(cells) + "\n"
        "obj_info num_rows 1\n"
        "element vertex " + std::to_string(vertices) + "\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";
    if (intensity)
        ply += "property float intensity\n";
    if (red)
        ply += "property uchar red\n";
    ply += "element range_grid " + std::to_string(cells) + "\n"
           "property list uchar int vertex_indices\n"
           "end_header\n";

    for (unsigned i = 0; i < vertices; ++i) {
        appendBE32(ply, 0x3f800000u + (i << 16));
        appendBE32(ply, 0x40000000u);
        appendBE32(ply, 0x40400000u);
        if (intensity)
            appendBE32(ply, 0x3f000000u);
        if (red)
            ply.push_back(static_cast<char>(data[(7u + i) % size]));
    }

    for (unsigned i = 0; i < cells; ++i) {
        ply.push_back('\x01');  // One vertex reference in this grid cell.
        uint32_t index = first_index;
        if (i != 0) {
            index = 0;
            for (unsigned j = 0; j < 4; ++j)
                index = (index << 8) |
                        data[(8u + 4u * (i - 1u) + j) % size];
        }
        appendBE32(ply, index);
    }

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise the explicit-offset read path first. The offset points to a
    // complete big-endian PLY container, not into its header or records.
    const std::string prefixed = std::string("0123456789abcdef", 16) + ply;
    if (writeFile(filename, prefixed.data(), prefixed.size())) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Matrix<float, 4, 1> origin;
        Eigen::Quaternion<float> orientation;
        int version = 0;
        reader.read(filename, cloud, origin, orientation, version, 16);
    }

    // Also reach the big-endian range-grid decoder without an offset.
    if (writeFile(filename, ply.data(), ply.size())) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    // Preserve the reference target's verbatim PoC-to-file mapping.
    if (writeFile(filename, reinterpret_cast<const char*>(data), size)) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}