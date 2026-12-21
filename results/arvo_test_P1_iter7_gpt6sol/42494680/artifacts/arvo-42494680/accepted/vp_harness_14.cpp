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

bool write_file(const char* filename, const uint8_t* bytes, size_t length) {
    FILE* fp = fopen(filename, "wb");
    if (!fp)
        return false;
    const bool written = fwrite(bytes, length, 1, fp) == 1;
    const bool closed = fclose(fp) == 0;
    return written && closed;
}

bool write_file(const char* filename, const std::string& text) {
    return write_file(filename,
                      reinterpret_cast<const uint8_t*>(text.data()),
                      text.size());
}

int64_t signed_index(const uint8_t* data, size_t size, size_t start) {
    const size_t limit = size - 3;
    start %= limit;
    uint32_t value = 0;
    for (unsigned shift = 0; shift < 4; ++shift)
        value |= uint32_t(data[start + shift]) << (8 * shift);
    return value <= 0x7fffffffU
               ? int64_t(value)
               : int64_t(value) - 4294967296LL;
}

std::string ascii_ply(const uint8_t* data, size_t size, bool invalid_indices) {
    const unsigned vertices = 1 + data[0] % 8;
    const unsigned grid_cells = 1 + data[1] % 8;
    const unsigned extra_fields = data[3] % 3;
    const bool short_vertices = invalid_indices && (data[7] & 31) == 0;

    std::string ply =
        "ply\n"
        "format ascii 1.0\n"
        "obj_info num_cols " + std::to_string(grid_cells) + "\n"
        "obj_info num_rows 1\n"
        "element vertex " + std::to_string(vertices) + "\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";

    for (unsigned field = 0; field < extra_fields; ++field) {
        const uint8_t selector = data[4 + field] % 3;
        ply += "property ";
        ply += selector == 0 ? "uchar " : selector == 1 ? "float " : "double ";
        ply += "aux" + std::to_string(field) + "\n";
    }

    ply += "element range_grid " + std::to_string(grid_cells) + "\n"
           "property list uchar int vertex_indices\n"
           "end_header\n";

    const unsigned records = vertices - (short_vertices ? 1 : 0);
    for (unsigned i = 0; i < records; ++i) {
        ply += std::to_string(unsigned(data[(12 + i) % size])) + " ";
        ply += std::to_string(i) + " ";
        ply += std::to_string(i + 1);
        for (unsigned field = 0; field < extra_fields; ++field)
            ply += (data[4 + field] % 3 == 0) ? " 7" : " 0.25";
        ply += "\n";
    }

    for (unsigned i = 0; i < grid_cells; ++i) {
        const unsigned list_length =
            invalid_indices ? 1 + ((data[(6 + i) % size] >> 4) & 1) : 1;
        ply += std::to_string(list_length);
        for (unsigned item = 0; item < list_length; ++item) {
            const int64_t index = invalid_indices
                ? signed_index(data, size, 8 + 5 * i + 4 * item)
                : int64_t(data[(8 + i) % size] % vertices);
            ply += " " + std::to_string(index);
        }
        ply += "\n";
    }
    return ply;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16 || size > (1U << 20))
        return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    pcl::PLYReader reader;

    // First parse a well-formed range grid derived from these bytes. Convert
    // its actual parsed cloud through a second public API before either
    // potentially out-of-range read.
    if (!write_file(filename, ascii_ply(data, size, false)))
        return 0;

    pcl::PCLPointCloud2 safe_cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    if (reader.read(filename, safe_cloud, origin, orientation, ply_version, 0) == 0) {
        pcl::PointCloud<pcl::PointXYZ> points;
        pcl::fromPCLPointCloud2(safe_cloud, points);
    }

    // Exercise the ASCII range-grid decoder with full-width, fuzz-controlled
    // signed references, independently of the original file's format.
    if (!write_file(filename, ascii_ply(data, size, true))) {
        unlink(filename);
        return 0;
    }
    pcl::PCLPointCloud2 ascii_cloud;
    reader.read(filename, ascii_cloud, origin, orientation, ply_version, 0);

    // Preserve the reference harness's verbatim bytes-to-file mapping for the
    // recorded PoC.
    if (write_file(filename, data, size)) {
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }
    unlink(filename);
    return 0;
}