#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H3: drive PLYReader::read through the binary_big_endian branch of
// parse_scalar_property<float>, so that vertexScalarPropertyCallback<float>
// writes past cloud_->data when the declared 'element vertex K' count is larger
// than the body's allocation justifies. The fuzzer owns K and the payload.
//
// We build the container in-harness: fixed magic/version/header with the
// binary_big_endian format line, carving the vertex count K from the first
// bytes and splicing the rest of the fuzz bytes as the big-endian float body.
//
// This differs from the ASCII PoC route: the swap_byte_order path and
// istream.read() binary consumption are only exercised in binary mode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the vertex count K from the first 4 bytes; give the fuzzer the
    // whole 32-bit range (do not clamp to a "safe" value). The library parses
    // this as a decimal text field in the header, so we render it as decimal.
    uint32_t K = (static_cast<uint32_t>(data[0]) << 24) |
                 (static_cast<uint32_t>(data[1]) << 16) |
                 (static_cast<uint32_t>(data[2]) << 8)  |
                 (static_cast<uint32_t>(data[3]));

    const uint8_t *payload = data + 4;
    size_t payload_size = size - 4;

    char kbuf[32];
    int klen = snprintf(kbuf, sizeof(kbuf), "%u", (unsigned)K);
    if (klen <= 0)
        return 0;

    // Build the header that forces the binary_big_endian branch and declares
    // K float vertices with a single scalar 'x' property.
    std::string blob;
    blob += "ply\n";
    blob += "format binary_big_endian 1.0\n";
    blob += "element vertex ";
    blob.append(kbuf, klen);
    blob += "\n";
    blob += "property float x\n";
    blob += "end_header\n";

    // Splice the fuzz-controlled body (big-endian float bytes) after the header.
    blob.append(reinterpret_cast<const char*>(payload), payload_size);

    // The reader API consumes a file path, matching the reference harness's
    // bytes-to-API mapping. We write the composed blob to a temp file.
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h3.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (!blob.empty())
        fwrite(blob.data(), 1, blob.size(), fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;

    // read() funnels through readHeader -> parse -> ply_parser::parse ->
    // parse_scalar_property<float> (binary branch) -> vertexScalarPropertyCallback.
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}