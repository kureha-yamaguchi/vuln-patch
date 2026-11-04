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

// H3: drive PLYReader through a binary_big_endian PLY whose declared vertex
// count is carved from the fuzz bytes (unclamped) and inconsistent with the
// payload, so the big-endian scalar-property / swap_byte_order path writes
// past cloud_->data via vertexScalarPropertyCallback<float>.
//
// Route differs from the accepted set: it uses PLYReader::readHeader (public
// entry point not yet exercised) to independently parse the header before the
// full read(), driving the same bytes through the parse/readHeader path first.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few bytes to carve the count and have some payload.
    if (size < 4)
        return 0;

    // Carve the vertex count directly from the fuzz bytes (whole range, no clamp).
    uint32_t K = (static_cast<uint32_t>(data[0]) << 24) |
                 (static_cast<uint32_t>(data[1]) << 16) |
                 (static_cast<uint32_t>(data[2]) << 8)  |
                 (static_cast<uint32_t>(data[3]));

    // Remainder is the big-endian float payload body (fuzzer owns it).
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    // Build the binary_big_endian container: fixed header, carved count,
    // several float properties so point_step and vertex layout are nontrivial.
    char countbuf[32];
    std::snprintf(countbuf, sizeof(countbuf), "%u", (unsigned)K);

    std::string header;
    header += "ply\n";
    header += "format binary_big_endian 1.0\n";
    header += "element vertex ";
    header += countbuf;
    header += "\n";
    header += "property float x\n";
    header += "property float y\n";
    header += "property float z\n";
    header += "end_header\n";

    std::string buf;
    buf.reserve(header.size() + payload_len);
    buf.append(header);
    buf.append(reinterpret_cast<const char *>(payload), payload_len);

    // Write to a temp file (PLYReader public API takes a filename).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_be.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    if (!buf.empty())
        std::fwrite(buf.data(), 1, buf.size(), fp);
    std::fclose(fp);

    // New route: exercise readHeader() directly (public entry point not in the
    // accepted set) before the full read. This drives the same bytes through
    // parse()/ply_parser::parse header handling where the count is consumed.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 ply_version, data_type, data_idx, 0);
    }

    // Anchored call: full read() consumes the binary_big_endian body and drives
    // parse_scalar_property<float> (big-endian / swap_byte_order branch) into
    // vertexScalarPropertyCallback<float>, which writes at
    // vertex_count_*point_step+offset with no bound against data.size().
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }

    std::remove(filename);
    return 0;
}