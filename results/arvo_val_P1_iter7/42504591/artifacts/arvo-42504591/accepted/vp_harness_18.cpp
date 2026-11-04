#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// Write a buffer to a temp file and return its name.
static bool write_temp(const char *name, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(name, "wb");
    if (!fp)
        return false;
    if (len)
        fwrite(buf, len, 1, fp);
    fclose(fp);
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---------------------------------------------------------------
    // ROUTE 1 (NEW): build an ASCII PLY container from the fuzz bytes,
    // carving the controlling fields (vertex count, property list) so
    // the fuzzer starts inside the ascii dialect and drives
    // parse_scalar_property<float> (ascii branch) directly via readHeader.
    //
    // This is run FIRST so that on the fixed build (where the known
    // overflow is gone) the fuzzer still explores this ascii route.
    // ---------------------------------------------------------------
    if (size >= 4) {
        // Carve a declared vertex count from the first 2 bytes.
        // Give libFuzzer the whole range (do NOT clamp to a "safe" value):
        // the point is that the declared count need not match the number
        // of body tokens, which is exactly the violated assumption.
        unsigned int decl_count = (unsigned int)data[0] | ((unsigned int)data[1] << 8);

        // Carve the number of float32 properties (1..8) from byte 2.
        unsigned int nprops = (data[2] % 8u) + 1u;

        std::string ply;
        ply  = "ply\n";
        ply += "format ascii 1.0\n";
        ply += "element vertex ";
        {
            char num[32];
            std::snprintf(num, sizeof(num), "%u", decl_count);
            ply += num;
        }
        ply += "\n";
        for (unsigned int i = 0; i < nprops; ++i) {
            char line[64];
            std::snprintf(line, sizeof(line), "property float32 p%u\n", i);
            ply += line;
        }
        ply += "end_header\n";

        // The remaining fuzz bytes form the body. We emit them as
        // whitespace-separated ascii float tokens so that the number of
        // scalar values actually parsed is driven by the body length,
        // independent of decl_count * nprops. We DO NOT bound the token
        // count against the declared allocation -- that mismatch is the
        // sibling condition (H2).
        const uint8_t *body = data + 3;
        size_t body_len = size - 3;

        // Interpret each body byte as a small float token; append plenty
        // of tokens (potentially far more than decl_count*nprops).
        for (size_t i = 0; i < body_len; ++i) {
            char tok[24];
            // Keep tokens valid floats so lexical_cast succeeds and the
            // callback actually fires (reaching the memcpy site).
            std::snprintf(tok, sizeof(tok), "%d.5 ", (int)body[i]);
            ply += tok;
        }
        ply += "\n";

        char hdr_file[256];
        std::snprintf(hdr_file, sizeof(hdr_file), "/tmp/libfuzzer_hdr.%d", getpid());
        if (write_temp(hdr_file, reinterpret_cast<const uint8_t *>(ply.data()), ply.size())) {
            pcl::PCLPointCloud2 cloud_hdr;
            pcl::PLYReader reader_hdr;
            Eigen::Vector4f origin;
            Eigen::Quaternionf orientation;
            int ply_version = 0, data_type = 0;
            unsigned int data_idx = 0;
            // Public entry point not yet exercised by the set: readHeader.
            // This walks parse -> parse_scalar_property (ascii branch).
            reader_hdr.readHeader(std::string(hdr_file), cloud_hdr, origin,
                                  orientation, ply_version, data_type,
                                  data_idx, 0);
            unlink(hdr_file);
        }
    }

    // ---------------------------------------------------------------
    // ROUTE 2 (ANCHOR): exact reference byte-to-API mapping so the
    // recorded PoC reproduces. The raw fuzz bytes are written verbatim
    // and fed to PLYReader::read, identical to the reference harness.
    // ---------------------------------------------------------------
    {
        char filename[256];
        std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
        if (write_temp(filename, data, size)) {
            pcl::PCLPointCloud2 cloud_blob;
            pcl::PLYReader reader;
            reader.read(filename, cloud_blob);
            unlink(filename);
        }
    }

    return 0;
}