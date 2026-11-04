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

// H3: Drive pcl::PLYReader::read through a binary_big_endian PLY whose
// 'element vertex K' count is inconsistent with the actual payload length,
// so the per-vertex scalar callbacks overflow cloud_->data via the
// big-endian / swap_byte_order branch of parse_scalar_property<float>.
//
// The fuzzer owns K and the payload. We synthesise a well-formed
// binary_big_endian header in the harness so the parser enters the binary
// path immediately, then splice the fuzz bytes as the vertex count field and
// the vertex data body.
//
// We ALSO keep the reference harness's exact byte-to-API mapping as a fallback
// path: if the input already looks like a full PLY stream (starts with "ply"),
// we hand (data,size) verbatim to reader.read(), so the recorded PoC still
// reaches the known site and anchors the fuzzer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_be.%d", getpid());

    // ---- Anchor path: input already looks like a raw PLY stream. ----
    // Feed it verbatim exactly as the reference harness does. This keeps the
    // recorded PoC a valid seed (same bytes-to-API mapping).
    if (size >= 3 && data[0] == 'p' && data[1] == 'l' && data[2] == 'y') {
        FILE *fp = fopen(filename, "wb");
        if (!fp)
            return 0;
        fwrite(data, size, 1, fp);
        fclose(fp);

        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
        unlink(filename);
        return 0;
    }

    // ---- Exploration path: build a binary_big_endian container. ----
    // Carve the vertex count K from the first 4 fuzz bytes; the rest is the
    // big-endian float payload. We do NOT clamp K: the whole 32-bit range is
    // handed to the parser so the count can wildly exceed the payload.
    if (size < 4)
        return 0;

    uint32_t K = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                 ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    // How many float properties per vertex: carve from one more byte if
    // available, otherwise default to 1. This varies point_step so later
    // callbacks land at different offsets.
    unsigned nprops = 1;
    if (payload_len >= 1) {
        nprops = (payload[0] % 4) + 1; // 1..4
    }

    char header[512];
    int hlen = 0;
    hlen += snprintf(header + hlen, sizeof(header) - hlen,
                     "ply\nformat binary_big_endian 1.0\n");
    hlen += snprintf(header + hlen, sizeof(header) - hlen,
                     "element vertex %u\n", (unsigned)K);
    static const char *propnames[4] = {"x", "y", "z", "intensity"};
    for (unsigned i = 0; i < nprops; ++i) {
        hlen += snprintf(header + hlen, sizeof(header) - hlen,
                         "property float %s\n", propnames[i]);
    }
    hlen += snprintf(header + hlen, sizeof(header) - hlen, "end_header\n");

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(header, 1, (size_t)hlen, fp);
    // Append the raw payload as the big-endian vertex body. The body length is
    // deliberately independent of K * nprops * sizeof(float), so a large K
    // forces the reader to iterate past the allocated cloud_->data.
    if (payload_len > 0)
        fwrite(payload, 1, payload_len, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}