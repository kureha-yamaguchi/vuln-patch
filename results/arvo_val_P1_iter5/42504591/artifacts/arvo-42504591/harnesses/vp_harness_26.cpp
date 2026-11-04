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

// Write a buffer to a temp file and run PLYReader::read on it.
static void run_reader(const uint8_t *buf, size_t len, const char *suffix)
{
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.%s", getpid(), suffix);

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    try {
        reader.read(filename, cloud_blob);
    } catch (...) {
        // library may throw on malformed input; swallow so we only report real faults
    }
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Route 1 (NEW): synthesized binary_big_endian container (H3) ----
    // Fixed header forces the parser into the binary_big_endian scalar path
    // (parse_scalar_property binary branch + swap_byte_order). The vertex
    // count K is carved from the fuzz bytes and given the full range, while
    // the body payload is whatever the fuzzer supplies. A K larger than the
    // bytes available -- or a point_step/body mismatch -- drives
    // vertexScalarPropertyCallback<float> to memcpy past cloud_->data.
    if (size >= 4)
    {
        // Carve K from the first 4 bytes, full 32-bit range, unclamped.
        uint32_t K = (uint32_t)data[0]
                   | ((uint32_t)data[1] << 8)
                   | ((uint32_t)data[2] << 16)
                   | ((uint32_t)data[3] << 24);

        const uint8_t *payload = data + 4;
        size_t payload_len = size - 4;

        // Build the big-endian PLY header with the carved vertex count.
        char header[256];
        int hlen = snprintf(header, sizeof(header),
            "ply\n"
            "format binary_big_endian 1.0\n"
            "element vertex %u\n"
            "property float x\n"
            "property float y\n"
            "property float z\n"
            "end_header\n",
            (unsigned)K);

        if (hlen > 0 && hlen < (int)sizeof(header))
        {
            size_t total = (size_t)hlen + payload_len;
            uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
            if (buf)
            {
                memcpy(buf, header, (size_t)hlen);
                if (payload_len)
                    memcpy(buf + hlen, payload, payload_len);
                run_reader(buf, total, "be");
                free(buf);
            }
        }
    }

    // ---- Anchor route: exact reference byte-to-API mapping ----
    // This preserves the recorded PoC's behaviour so it remains a valid seed:
    // the raw (data, size) bytes are written verbatim and passed to
    // PLYReader::read the same way the reference harness does.
    run_reader(data, size, "raw");

    return 0;
}