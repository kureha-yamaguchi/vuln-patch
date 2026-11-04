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

// H2: drive the same PoC bytes through PLYReader::read exactly as the
// reference harness does (byte-to-API mapping preserved), then EXPLORE
// around that anchor by also feeding a second, synthesised float64/double
// PLY container carved from the fuzz bytes so the double-typed scalar
// property template path (parse_scalar_property<double> ->
// vertexScalarPropertyCallback<double>) is exercised.

static void run_read(const uint8_t *buf, size_t n) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.%ld", getpid(), (long)n);

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (n)
        fwrite(buf, n, 1, fp);
    fclose(fp);

    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    } catch (...) {
        // library may throw; mirror defensive behaviour
    }

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR: exact reference byte-to-API mapping for the PoC ----
    run_read(data, size);

    // ---- EXPLORE: synthesise a float64/double ASCII PLY container ----
    // Scaffold with fixed header bytes selecting the double template path;
    // carve the vertex count from the fuzz bytes (unclamped) and splice the
    // fuzz payload as the numeric data rows.
    if (size >= 2) {
        // Carve vertex count N from first two bytes (full range, unclamped).
        unsigned int N = (unsigned int)data[0] | ((unsigned int)data[1] << 8);

        char header[256];
        int hlen = snprintf(header, sizeof(header),
                            "ply\n"
                            "format ascii 1.0\n"
                            "element vertex %u\n"
                            "property double x\n"
                            "property double y\n"
                            "property double z\n"
                            "end_header\n",
                            N);
        if (hlen > 0 && (size_t)hlen < sizeof(header)) {
            // Build the full buffer: header + remaining fuzz bytes as data body.
            const uint8_t *body = data + 2;
            size_t body_len = size - 2;

            size_t total = (size_t)hlen + body_len;
            uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
            if (buf) {
                memcpy(buf, header, (size_t)hlen);
                if (body_len)
                    memcpy(buf + hlen, body, body_len);
                run_read(buf, total);
                free(buf);
            }
        }
    }

    return 0;
}