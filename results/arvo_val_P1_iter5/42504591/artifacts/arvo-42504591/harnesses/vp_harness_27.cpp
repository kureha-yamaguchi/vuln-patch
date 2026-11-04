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

// H3: drive PLYReader::read through the binary_big_endian branch so that
// parse_scalar_property<float> reads big-endian floats and the vertex
// scalar callback overflows cloud_->data. We first run the PoC bytes
// exactly as the reference harness does (so the seeded PoC still crashes
// the vulnerable build), then build a big_endian container from the fuzz
// bytes and read that too, opening the binary_big_endian route.

static void write_and_read(const uint8_t *buf, size_t len)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_be.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    fwrite(buf, 1, len, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Anchor: feed the raw PoC bytes to the API exactly as the
    //      reference harness does, so the recorded PoC still triggers. ----
    {
        char filename[256];
        sprintf(filename, "/tmp/libfuzzer.%d", getpid());
        FILE *fp = fopen(filename, "wb");
        if (fp) {
            fwrite(data, size, 1, fp);
            fclose(fp);
            pcl::PCLPointCloud2 cloud_blob;
            pcl::PLYReader reader;
            reader.read(filename, cloud_blob);
            unlink(filename);
        }
    }

    // ---- Explore: construct a binary_big_endian PLY container, carving the
    //      vertex count (K) explicitly from the fuzz bytes so it can be
    //      inconsistent with the payload that follows. ----
    if (size < 4)
        return 0;

    // Carve K from the first 4 bytes; give the fuzzer the whole range.
    uint32_t K = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                 ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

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
    if (hlen <= 0 || (size_t)hlen >= sizeof(header))
        return 0;

    size_t total = (size_t)hlen + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;
    memcpy(buf, header, (size_t)hlen);
    if (payload_len)
        memcpy(buf + hlen, payload, payload_len);

    write_and_read(buf, total);

    free(buf);
    return 0;
}