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

// H2: drive pcl::io::ply::ply_parser::parse_scalar_property<double> through
// the public PLYReader::read API. We keep the reference harness's exact
// byte-to-API mapping (write raw (data,size) to a temp file, call read),
// so the recorded PoC still reaches the overflowing memcpy unchanged.
//
// Exploration: on a second pass we also splice the raw fuzz bytes into a
// synthesized ASCII PLY whose vertex properties are declared as 'double',
// forcing the double-template instantiation of the scalar callback. The
// declared vertex count is carved directly from the fuzz bytes and handed
// to libFuzzer with no clamping, so a header/data mismatch can overflow.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Pass 1: anchor. Exact reference byte-to-API mapping. ----
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        char filename[256];
        sprintf(filename, "/tmp/libfuzzer_ply.%d", getpid());

        FILE *fp = fopen(filename, "wb");
        if (fp) {
            if (size) fwrite(data, size, 1, fp);
            fclose(fp);
            try {
                reader.read(filename, cloud_blob);
            } catch (...) {
                // library may throw; swallow like the project does
            }
            unlink(filename);
        }
    }

    // ---- Pass 2: explore the double-template path (H2). ----
    // Carve a vertex count from the first bytes, build an ASCII PLY whose
    // vertex properties are declared 'double', and append the fuzz bytes as
    // the (ascii) data section. The fuzzer owns the count and the row values.
    if (size >= 4) {
        // Carve a 32-bit count from the first 4 bytes, no clamping on range.
        uint32_t count = (uint32_t)data[0] |
                         ((uint32_t)data[1] << 8) |
                         ((uint32_t)data[2] << 16) |
                         ((uint32_t)data[3] << 24);

        const uint8_t *payload = data + 4;
        size_t payload_size = size - 4;

        char header[256];
        int hlen = snprintf(header, sizeof(header),
            "ply\n"
            "format ascii 1.0\n"
            "element vertex %u\n"
            "property double x\n"
            "property double y\n"
            "property double z\n"
            "end_header\n",
            (unsigned)count);

        if (hlen > 0 && (size_t)hlen < sizeof(header)) {
            char filename[256];
            sprintf(filename, "/tmp/libfuzzer_ply_d.%d", getpid());

            FILE *fp = fopen(filename, "wb");
            if (fp) {
                fwrite(header, (size_t)hlen, 1, fp);
                if (payload_size)
                    fwrite(payload, payload_size, 1, fp);
                fclose(fp);

                pcl::PCLPointCloud2 cloud_blob;
                pcl::PLYReader reader;
                try {
                    reader.read(filename, cloud_blob);
                } catch (...) {
                }
                unlink(filename);
            }
        }
    }

    return 0;
}