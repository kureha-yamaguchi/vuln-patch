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
#include <string>
#include <unistd.h>
#include <Eigen/Geometry>

// H3: drive range_grid vertex_indices through the binary_little_endian parser.
// We build a binary PLY container in the harness with a fixed header that
// forces the binary parser path, then splice fuzz-controlled bytes into the
// vertex float block and into the range_grid records (uchar list size + int32
// indices).  The indices are given to the fuzzer WHOLE (not clamped) so an
// index past the vertex block reaches the unchecked multiply-and-memcpy site.

static void write_u32_le(std::string &s, uint32_t v) {
    s.push_back((char)(v & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
    s.push_back((char)((v >> 16) & 0xff));
    s.push_back((char)((v >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve the controlling counts from the first bytes, give full range.
    // N = declared vertex count (sizes cloud_->data via resize).
    // M = declared range_grid count (number of cells remapped).
    uint32_t N = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
    uint32_t M = (uint32_t)data[2] | ((uint32_t)data[3] << 8);

    // Keep container construction bounded but let the values be adversarial.
    N &= 0x3ff;   // up to ~1023 vertices -> bounded resize
    M &= 0x3ff;

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    // Build the binary_little_endian header.
    std::string buf;
    buf += "ply\n";
    buf += "format binary_little_endian 1.0\n";
    buf += "element vertex ";
    buf += std::to_string(N);
    buf += "\n";
    buf += "property float x\n";
    buf += "property float y\n";
    buf += "property float z\n";
    buf += "element range_grid ";
    buf += std::to_string(M);
    buf += "\n";
    buf += "property list uchar int vertex_indices\n";
    buf += "end_header\n";

    // Vertex block: N * 3 floats = N * 12 bytes, taken from the fuzz payload
    // (so the fuzzer can shape them, but they do not matter for the overflow).
    size_t pos = 0;
    size_t vertex_bytes = (size_t)N * 12u;
    for (size_t i = 0; i < vertex_bytes; ++i) {
        buf.push_back(pos < payload_size ? (char)payload[pos] : (char)0);
        ++pos;
    }

    // Range_grid records: for each of the M cells emit:
    //   1 byte list size (number of indices)
    //   list_size * int32 indices (fuzzer-controlled, UNCLAMPED)
    for (uint32_t cell = 0; cell < M; ++cell) {
        // list size carved from payload; bound to a small range so we emit a
        // sane container but still allow empty (0) and non-empty cells.
        uint8_t list_size = (pos < payload_size) ? (uint8_t)(payload[pos] & 0x07) : 0;
        ++pos;
        buf.push_back((char)list_size);

        for (uint8_t k = 0; k < list_size; ++k) {
            uint32_t idx = 0;
            for (int b = 0; b < 4; ++b) {
                uint8_t byte = (pos < payload_size) ? payload[pos] : 0;
                ++pos;
                idx |= ((uint32_t)byte) << (8 * b);
            }
            // DO NOT clamp idx: this is the value whose assumption we test.
            write_u32_le(buf, idx);
        }
    }

    // Write to a temp file (PLYReader::read takes a path).
    char filename[256];
    sprintf(filename, "/tmp/ply_h3.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(buf.data(), 1, buf.size(), fp);
    fclose(fp);

    const std::string path(filename);

    // Route 1 (NEW): the full read overload with origin/orientation/version,
    // driving the binary range_grid remap directly.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        // 6-arg read(file, cloud, origin, orientation, version, offset)
        reader.read(path, cloud_blob, origin, orientation, ply_version, 0);
    }

    // Route 2: the simple overload (same bytes, sibling entry) so a fix that
    // only hardens one overload is still exercised here.
    {
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read(path, cloud_blob2);
    }

    unlink(filename);
    return 0;
}