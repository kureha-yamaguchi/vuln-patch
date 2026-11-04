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

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<double> via the
// PLYReader::read public API by feeding the fuzz bytes exactly the way the
// reference harness does (raw bytes to a temp file, then reader.read).
//
// The reference harness's byte-to-API mapping is preserved verbatim so the
// recorded PoC still triggers. Exploration happens via an ADDITIONAL call:
// we also synthesize a float64/double-typed PLY header in-memory and feed the
// fuzzed payload as the data section, so the double-template scalar callback
// path is exercised with fuzzer-owned vertex count and row values.

static void run_read_on_bytes(const uint8_t *buf, size_t n) {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.%ld", getpid(), (long) n);

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (n)
        fwrite(buf, n, 1, fp);
    fclose(fp);

    try {
        reader.read(filename, cloud_blob);
    } catch (...) {
        unlink(filename);
        return;
    }
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Anchor: exact reference-harness byte-to-API mapping ----
    // This is what makes the recorded PoC a valid seed for the fuzzer.
    run_read_on_bytes(data, size);

    // ---- Explore: H2 double/float64 scalar property path ----
    // Build a PLY ascii container whose vertex properties are declared as
    // float64 (double) so parse_scalar_property<double> and
    // vertexScalarPropertyCallback<double> are instantiated and reached.
    //
    // The declared vertex count N and the numeric row data are both carved
    // from the fuzz bytes and given the full range (no clamping), so the
    // number of scalar values actually fed can diverge from the declared
    // count / allocated buffer size -> the same unbounded memcpy root cause.
    {
        // Carve a vertex count directly from the leading bytes (full range).
        unsigned int N = 0;
        if (size >= 4) {
            N = (unsigned int) data[0]
              | ((unsigned int) data[1] << 8)
              | ((unsigned int) data[2] << 16)
              | ((unsigned int) data[3] << 24);
        } else {
            for (size_t i = 0; i < size; ++i)
                N = (N << 8) | data[i];
        }

        // Build header with float64 (double) properties.
        char header[256];
        int hlen = snprintf(header, sizeof(header),
                            "ply\n"
                            "format ascii 1.0\n"
                            "element vertex %u\n"
                            "property float64 x\n"
                            "property float64 y\n"
                            "property float64 z\n"
                            "end_header\n",
                            N);
        if (hlen > 0 && hlen < (int) sizeof(header)) {
            // Append the fuzz bytes verbatim as the data section. The parser
            // reads ascii tokens; the fuzzer can mutate these into arbitrary
            // sequences of numbers and whitespace, controlling how many
            // scalar callbacks actually fire relative to the declared count.
            size_t total = (size_t) hlen + size;
            unsigned char *combined = (unsigned char *) malloc(total ? total : 1);
            if (combined) {
                memcpy(combined, header, (size_t) hlen);
                if (size)
                    memcpy(combined + hlen, data, size);
                run_read_on_bytes(combined, total);
                free(combined);
            }
        }
    }

    return 0;
}