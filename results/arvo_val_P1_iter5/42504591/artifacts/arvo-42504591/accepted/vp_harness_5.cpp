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

// Run the given byte buffer through PLYReader::read exactly the way the
// reference harness does: dump to a temp file, call read(), unlink.
static void run_read(const uint8_t *buf, size_t len, int tag) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.%d", getpid(), tag);

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, len, 1, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Route 1 (ANCHOR): feed the raw PoC bytes to read() unchanged. ----
    // This keeps the recorded PoC a valid seed: identical byte-to-API mapping
    // as the reference harness. On the vulnerable build the PoC crashes here.
    run_read(data, size, 0);

    // ---- Route 2 (EXPLORE / H3): binary_big_endian scalar-property path. ----
    // Build a binary_big_endian PLY container in the harness. The header's
    // vertex count K is carved from the fuzz bytes (full range, unclamped) and
    // the body is the remaining fuzz bytes interpreted as big-endian float
    // payload. A count larger than the payload / allocation drives
    // parse_scalar_property<float> (binary_big_endian branch, swap_byte_order
    // on little-endian hosts) into vertexScalarPropertyCallback writing past
    // cloud_->data.
    if (size >= 4) {
        // Carve K from the first 4 bytes (little-endian for the harness's own
        // field; this is NOT the PoC field, just our synthetic count).
        uint32_t K = (uint32_t)data[0]
                   | ((uint32_t)data[1] << 8)
                   | ((uint32_t)data[2] << 16)
                   | ((uint32_t)data[3] << 24);

        const uint8_t *payload = data + 4;
        size_t payload_len = size - 4;

        std::string ply;
        ply += "ply\n";
        ply += "format binary_big_endian 1.0\n";
        ply += "element vertex ";
        {
            char num[32];
            snprintf(num, sizeof(num), "%u", (unsigned)K);
            ply += num;
        }
        ply += "\n";
        ply += "property float x\n";
        ply += "property float y\n";
        ply += "property float z\n";
        ply += "end_header\n";

        size_t header_len = ply.size();
        size_t total = header_len + payload_len;

        uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
        if (buf) {
            memcpy(buf, ply.data(), header_len);
            if (payload_len)
                memcpy(buf + header_len, payload, payload_len);
            run_read(buf, total, 1);
            free(buf);
        }
    }

    // ---- Route 3 (EXPLORE variant): single float property, big-endian. ----
    // A narrower per-point layout (point_step = 4) makes the mismatch between
    // the declared vertex count and the supplied body easier for the fuzzer to
    // amplify, exercising the same swap_byte_order write path with a different
    // point_step.
    if (size >= 2) {
        uint32_t K2 = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

        const uint8_t *payload = data + 2;
        size_t payload_len = size - 2;

        std::string ply;
        ply += "ply\n";
        ply += "format binary_big_endian 1.0\n";
        ply += "element vertex ";
        {
            char num[32];
            snprintf(num, sizeof(num), "%u", (unsigned)K2);
            ply += num;
        }
        ply += "\n";
        ply += "property float intensity\n";
        ply += "end_header\n";

        size_t header_len = ply.size();
        size_t total = header_len + payload_len;

        uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
        if (buf) {
            memcpy(buf, ply.data(), header_len);
            if (payload_len)
                memcpy(buf + header_len, payload, payload_len);
            run_read(buf, total, 2);
            free(buf);
        }
    }

    return 0;
}