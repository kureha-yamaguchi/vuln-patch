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

// Write a buffer to a temp file and run PLYReader::read over it.
static void run_ply_read(const uint8_t *buf, size_t len, const char *tag) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.%s", getpid(), tag);

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    // read() -> readHeader() -> parse() -> ply_parser::parse() ->
    // parse_scalar_property<double> -> vertexScalarPropertyCallback<double>
    reader.read(filename, cloud_blob);

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Route 1 (anchor): feed the raw fuzz bytes to the API exactly as the
    // reference harness does, so the recorded PoC reproduces unchanged. ----
    run_ply_read(data, size, "raw");

    // ---- Route 2 (H3, new route): build a float64-dialect PLY container in the
    // harness so scalarPropertyDefinitionCallback<double> binds
    // vertexScalarPropertyCallback<double>, then splice fuzz bytes into the
    // body (the token stream) which drives the write offset. ----
    if (size < 4)
        return 0;

    // Carve the declared vertex count from the first 2 fuzz bytes; give the
    // fuzzer the whole range (do NOT clamp to the real body length). A small
    // declared count with a large body body is exactly the overflow condition.
    unsigned int declared = (unsigned int)data[0] | ((unsigned int)data[1] << 8);

    // The remaining bytes become the data body tokens.
    const uint8_t *body = data + 2;
    size_t body_len = size - 2;

    // Build the float64 ASCII PLY header.
    // Header declares three float64 vertex scalar properties so point_step is
    // 3*sizeof(double); the body floods scalar tokens through the ascii branch
    // of parse_scalar_property<double>.
    char header[256];
    int hn = snprintf(header, sizeof(header),
                      "ply\n"
                      "format ascii 1.0\n"
                      "element vertex %u\n"
                      "property float64 x\n"
                      "property float64 y\n"
                      "property float64 z\n"
                      "end_header\n",
                      declared);
    if (hn < 0)
        hn = 0;
    if ((size_t)hn >= sizeof(header))
        hn = (int)sizeof(header) - 1;

    size_t total = (size_t)hn + body_len;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (buf) {
        memcpy(buf, header, (size_t)hn);
        if (body_len)
            memcpy(buf + hn, body, body_len);
        run_ply_read(buf, total, "f64a");
        free(buf);
    }

    // ---- Route 3 (H3 binary variant): same float64 properties but the binary
    // little-endian branch of parse_scalar_property<double>, which reads values
    // straight from the stream with no offset check. ----
    char header2[256];
    int hn2 = snprintf(header2, sizeof(header2),
                       "ply\n"
                       "format binary_little_endian 1.0\n"
                       "element vertex %u\n"
                       "property float64 x\n"
                       "property float64 y\n"
                       "property float64 z\n"
                       "end_header\n",
                       declared);
    if (hn2 < 0)
        hn2 = 0;
    if ((size_t)hn2 >= sizeof(header2))
        hn2 = (int)sizeof(header2) - 1;

    size_t total2 = (size_t)hn2 + body_len;
    uint8_t *buf2 = (uint8_t *)malloc(total2 ? total2 : 1);
    if (buf2) {
        memcpy(buf2, header2, (size_t)hn2);
        if (body_len)
            memcpy(buf2 + hn2, body, body_len);
        run_ply_read(buf2, total2, "f64b");
        free(buf2);
    }

    return 0;
}