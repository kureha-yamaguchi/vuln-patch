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

// Primary anchor: feed the raw fuzz bytes to PLYReader::read exactly the way
// the reference harness does, so the recorded PoC still triggers unchanged.
static void run_raw(const uint8_t *data, size_t size) {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_raw.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    fwrite(data, size, 1, fp);
    fclose(fp);

    try {
        reader.read(filename, cloud_blob);
    } catch (...) {
        unlink(filename);
        return;
    }
    unlink(filename);
}

// H2 exploration: build an ascii PLY whose vertex element declares a
// 'property double x' (float64), so the parser takes the
// parse_scalar_property<double> path and dispatches to
// vertexScalarPropertyCallback<double> (sizeof == 8). The fuzzer owns the
// declared vertex count and the numeric row values, so it can make the number
// of emitted scalar callbacks diverge from the count used to size cloud_->data.
static void run_double_variant(const uint8_t *data, size_t size) {
    // Carve a declared vertex count from the first 4 bytes; give libFuzzer the
    // whole 32-bit range (do NOT clamp to a safe value).
    uint32_t declared_count = 0;
    if (size >= 4) {
        memcpy(&declared_count, data, 4);
    }
    const uint8_t *payload = (size >= 4) ? data + 4 : data;
    size_t payload_len = (size >= 4) ? size - 4 : size;

    // Fixed header that forces the double (float64) scalar path.
    char header[256];
    int header_len = snprintf(header, sizeof(header),
                              "ply\n"
                              "format ascii 1.0\n"
                              "element vertex %u\n"
                              "property double x\n"
                              "property double y\n"
                              "property double z\n"
                              "end_header\n",
                              (unsigned)declared_count);
    if (header_len <= 0)
        return;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_dbl.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    fwrite(header, 1, (size_t)header_len, fp);
    // Splice the fuzz payload verbatim as the data section rows. The fuzzer's
    // mutations decide how many numeric tokens (scalar callbacks) actually get
    // emitted, independent of the declared vertex count above.
    if (payload_len)
        fwrite(payload, 1, payload_len, fp);
    fputc('\n', fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    try {
        reader.read(filename, cloud_blob);
    } catch (...) {
        unlink(filename);
        return;
    }
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) Anchor: replay the fuzz bytes exactly as the reference harness does,
    //    keeping the recorded PoC a valid, crashing seed.
    run_raw(data, size);

    // 2) Explore H2: drive the same bytes through the float64/double scalar
    //    property template path.
    run_double_variant(data, size);

    return 0;
}