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

// H2 sibling probe: drive PLYReader::read on the recorded PoC bytes exactly as
// the reference harness does (so the seed still triggers), and additionally
// synthesise a float64 (double) PLY header + ascii rows so the double-template
// instantiation of parse_scalar_property / vertexScalarPropertyCallback<double>
// is exercised along the same unbounded-memcpy path.

static void run_read(const uint8_t *buf, size_t len) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);

    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    } catch (...) {
        unlink(filename);
        return;
    }
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) ANCHOR: feed the raw PoC bytes to the API exactly like the reference
    //    harness (same byte-to-API mapping; no prefix consumed, no re-encoding).
    run_read(data, size);

    // 2) EXPLORE (H2): build a double-typed ascii PLY around the fuzz bytes so
    //    parse_scalar_property<double> / vertexScalarPropertyCallback<double>
    //    is driven. The declared vertex count is carved from the fuzz bytes and
    //    given the full range; the data rows come from the fuzz payload, so the
    //    number of scalar values emitted can diverge from the declared count.
    if (size >= 4) {
        // Carve a declared vertex count from the first 4 bytes (full range).
        uint32_t n = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                     ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

        char header[256];
        int hn = snprintf(header, sizeof(header),
                          "ply\n"
                          "format ascii 1.0\n"
                          "element vertex %u\n"
                          "property double x\n"
                          "property double y\n"
                          "property double z\n"
                          "end_header\n",
                          n);
        if (hn > 0 && hn < (int)sizeof(header)) {
            size_t payload_len = size - 4;
            const uint8_t *payload = data + 4;

            size_t total = (size_t)hn + payload_len;
            uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
            if (buf) {
                memcpy(buf, header, hn);
                if (payload_len)
                    memcpy(buf + hn, payload, payload_len);
                run_read(buf, total);
                free(buf);
            }
        }
    }

    return 0;
}