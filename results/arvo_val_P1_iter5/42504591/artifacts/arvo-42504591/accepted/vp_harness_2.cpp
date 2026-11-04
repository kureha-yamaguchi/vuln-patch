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

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<float> through the
// binary_little_endian branch. We build a binary PLY container in the harness
// with a vertex count K that is DELIBERATELY not clamped to the actual payload
// length, so that more scalar_property_callback invocations fire than
// cloud_->data was sized for -> write past cloud_->data in
// vertexScalarPropertyCallback<float>.
//
// To keep the recorded (ascii) PoC a valid seed we detect our own binary
// container via a 1-byte selector. The PoC (starts with 'p' 'l' 'y') does NOT
// match the selector, so it is passed through verbatim to reader.read exactly
// as the reference harness does.

static void write_file(const char *fn, const uint8_t *buf, size_t n) {
    FILE *fp = fopen(fn, "wb");
    if (!fp) return;
    if (n) fwrite(buf, 1, n, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply.%d", getpid());

    // Selector byte: 0xBE => build a binary_little_endian container (H2 route).
    // Anything else (including the PoC, which begins with 'p') => passthrough,
    // preserving the reference harness's byte-to-API mapping for the seed.
    const uint8_t selector = data[0];

    if (selector != 0xBE) {
        // --- Anchor path: exact reference-harness mapping ---
        write_file(filename, data, size);

        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);

        unlink(filename);
        return 0;
    }

    // --- H2 exploration path: binary_little_endian container ---
    // Layout of (data, size) after the selector byte:
    //   [0]      selector (0xBE)
    //   [1..4]   K : uint32 little-endian, vertex count written into header
    //            (NOT clamped to the payload length -- fuzzer owns full range)
    //   [5..]    raw little-endian float payload for the vertex body
    const uint8_t *p = data + 1;
    size_t rem = size - 1;

    uint32_t K = 0;
    if (rem >= 4) {
        K = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
            ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
        p += 4;
        rem -= 4;
    } else {
        // not enough bytes to carve K; still try with K derived from what we have
        for (size_t i = 0; i < rem; ++i)
            K |= ((uint32_t)p[i]) << (8 * i);
        p += rem;
        rem = 0;
    }

    // Keep K in a range that lets the library actually allocate (avoid the
    // allocator OOM path) while still allowing count >> payload, which is the
    // violation we want to probe. Do NOT clamp to the payload length.
    K &= 0xFFFF; // up to 65535 vertices; point_step for single float = 4 bytes

    // Build the header. Single 'property float x' => point_step = 4.
    char header[256];
    int hlen = snprintf(header, sizeof(header),
                        "ply\n"
                        "format binary_little_endian 1.0\n"
                        "element vertex %u\n"
                        "property float x\n"
                        "end_header\n",
                        (unsigned)K);
    if (hlen <= 0 || hlen >= (int)sizeof(header))
        return 0;

    // Assemble header + raw float payload (whatever bytes remain).
    size_t total = (size_t)hlen + rem;
    uint8_t *file_buf = (uint8_t *)malloc(total ? total : 1);
    if (!file_buf)
        return 0;
    memcpy(file_buf, header, hlen);
    if (rem)
        memcpy(file_buf + hlen, p, rem);

    write_file(filename, file_buf, total);
    free(file_buf);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}