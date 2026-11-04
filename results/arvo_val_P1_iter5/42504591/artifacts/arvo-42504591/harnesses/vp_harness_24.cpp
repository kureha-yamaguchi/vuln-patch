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

// Write a buffer to a temp file and run PLYReader::read on it.
static void run_reader(const uint8_t *buf, size_t len, const char *tag) {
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
    reader.read(filename, cloud_blob);
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ----------------------------------------------------------------
    // Route 1 (NEW): H2 -- binary_little_endian branch of
    // parse_scalar_property<float>. We build a binary PLY container in
    // the harness so the fuzzer starts inside the right dialect, and we
    // carve the 'element vertex N' count explicitly from the fuzz bytes
    // WITHOUT clamping it, so the body payload can supply more scalar
    // values than endHeaderCallback sized cloud_->data for. The binary
    // istream.read() path then drives vertexScalarPropertyCallback<float>
    // past data.size() -- the sibling of the ascii PoC.
    // ----------------------------------------------------------------
    if (size >= 4) {
        // First 4 bytes decide the declared vertex count K (full range).
        uint32_t K = (uint32_t)data[0]
                   | ((uint32_t)data[1] << 8)
                   | ((uint32_t)data[2] << 16)
                   | ((uint32_t)data[3] << 24);

        const uint8_t *payload = data + 4;
        size_t payload_len = size - 4;

        // Build the fixed binary_little_endian header with a single
        // 'property float x', then splice the fuzzer-owned count and the
        // raw little-endian float payload after end_header.
        std::string hdr;
        hdr += "ply\n";
        hdr += "format binary_little_endian 1.0\n";
        hdr += "element vertex ";
        hdr += std::to_string(K);
        hdr += "\n";
        hdr += "property float x\n";
        hdr += "end_header\n";

        std::string file;
        file.reserve(hdr.size() + payload_len);
        file.append(hdr);
        file.append(reinterpret_cast<const char *>(payload), payload_len);

        run_reader(reinterpret_cast<const uint8_t *>(file.data()),
                   file.size(), "bin");
    }

    // ----------------------------------------------------------------
    // Route 2 (ANCHOR): feed the raw fuzz bytes straight to the public
    // API exactly as the reference harness does, so the recorded ascii
    // PoC remains a valid triggering seed. This keeps the byte-to-API
    // mapping intact; the fuzzer's mutations of this input also explore
    // the ascii header/count path around the anchor.
    // ----------------------------------------------------------------
    run_reader(data, size, "raw");

    return 0;
}