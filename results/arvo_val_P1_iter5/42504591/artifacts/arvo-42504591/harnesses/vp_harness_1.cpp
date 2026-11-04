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

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<float> through the
// BINARY (binary_little_endian) branch of PLYReader::read.
//
// Root cause: vertexScalarPropertyCallback writes each scalar at
//   cloud_->data[vertex_count_ * point_step + vertex_offset_before_]
// and assumes data was sized (in endHeaderCallback) for exactly the number of
// vertices the body delivers, with a fixed per-vertex layout. The header's
// 'element vertex K' drives the allocation, but the binary payload length is
// never checked against K. If the body carries more values than K vertices
// worth, or the layout implied by the header differs from the allocation, the
// write runs past data.size().
//
// This harness builds a binary_little_endian container with a fuzzer-controlled
// vertex count K and a fuzzer-controlled raw float payload, so the number of
// scalar callbacks fired is decoupled from the allocation sized from K. The
// fuzzer owns K (full range, not clamped) and the payload bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few bytes to carve the controlling fields.
    if (size < 8)
        return 0;

    // Carve the vertex count K from the first 4 bytes (full 32-bit range,
    // deliberately NOT clamped to the payload length).
    uint32_t K;
    memcpy(&K, data, 4);

    // Carve the number of declared 'property float' columns from the 5th byte,
    // 1..8, so point_step varies independently of the payload.
    unsigned ncols = (data[4] % 8u) + 1u;

    // Remaining bytes are the raw little-endian binary payload spliced directly
    // after end_header.
    const uint8_t *payload = data + 5;
    size_t payload_len = size - 5;

    // Build the PLY header + binary body in memory, then hand it to the real
    // public API (PLYReader::read) via a temp file (PLY has no in-memory reader).
    char header[512];
    int hlen = 0;
    hlen += snprintf(header + hlen, sizeof(header) - hlen,
                     "ply\n"
                     "format binary_little_endian 1.0\n"
                     "element vertex %u\n", (unsigned)K);
    static const char *names[8] = {"x","y","z","nx","ny","nz","s","t"};
    for (unsigned i = 0; i < ncols && hlen < (int)sizeof(header) - 64; ++i) {
        hlen += snprintf(header + hlen, sizeof(header) - hlen,
                         "property float %s\n", names[i]);
    }
    hlen += snprintf(header + hlen, sizeof(header) - hlen, "end_header\n");

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_h2.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(header, 1, (size_t)hlen, fp);
    if (payload_len)
        fwrite(payload, 1, payload_len, fp);
    fclose(fp);

    // Drive the real public funnel: read() -> readHeader()/parse() ->
    // ply_parser::parse() -> parse_scalar_property<float> (binary branch) ->
    // vertexScalarPropertyCallback<float>.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}