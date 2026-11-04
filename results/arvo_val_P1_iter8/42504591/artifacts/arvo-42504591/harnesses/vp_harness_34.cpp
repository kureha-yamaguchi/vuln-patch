#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/io/ascii_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// Write bytes to a temp file, return its path in out (must be >= 256 bytes).
static bool write_tmp(const char *suffix, const uint8_t *data, size_t size, char *out) {
    sprintf(out, "/tmp/libfuzzer_%s.%d", suffix, (int)getpid());
    FILE *fp = fopen(out, "wb");
    if (!fp)
        return false;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---------------------------------------------------------------
    // Route H8: pcl::ASCIIReader::read on an ASCII point-cloud dialect.
    //
    // We build an ASCII header where the declared cloud dimensions can
    // exceed the data actually present. ASCIIReader sizes a
    // PCLPointCloud2 from header-declared counts and fills per-point
    // data, making the same declared-count-equals-data assumption as
    // the PLY vertexScalarPropertyCallback memcpy.
    //
    // We carve the controlling row/width count from the first fuzz
    // bytes and hand libFuzzer the whole range (not clamped), then
    // splice the remaining fuzz bytes as the data rows.
    // ---------------------------------------------------------------
    {
        // carve a declared point count from first 4 bytes
        uint32_t declared = 0;
        size_t off = 0;
        for (int i = 0; i < 4 && off < size; ++i, ++off)
            declared = (declared << 8) | data[off];
        const uint8_t *payload = data + off;
        size_t payload_size = size - off;

        // Build an ASCII point file body from the fuzz payload bytes.
        // The fuzzer owns the row content/widths via the payload.
        std::string body;
        body.reserve(payload_size + 1);
        for (size_t i = 0; i < payload_size; ++i) {
            unsigned char c = payload[i];
            // Keep it as text-ish rows: map non-printable to spaces/newlines
            // but still let the fuzzer control structure.
            body.push_back(static_cast<char>(c));
        }
        if (body.empty())
            body = "1 2 3\n";

        char ascii_path[256];
        if (write_tmp("ascii", reinterpret_cast<const uint8_t *>(body.data()),
                      body.size(), ascii_path)) {
            try {
                pcl::ASCIIReader areader;
                // Configure a field spec so the reader expects per-point
                // scalar fields; declared width/height from fuzz bytes can
                // exceed the data rows present.
                areader.setInputFields(pcl::PointXYZ());
                areader.setExtension(".txt");
                // Use the declared count (unclamped) to drive expectations.
                // The simple public read(file_name, cloud) virtual signature.
                pcl::PCLPointCloud2 acloud;
                acloud.width = declared;
                acloud.height = 1;
                areader.read(ascii_path, acloud);
            } catch (...) {
                // library may throw; swallow as reference harnesses do.
            }
            unlink(ascii_path);
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: feed the exact PoC bytes to the PLYReader the same way the
    // reference harness does, so the recorded PoC still reproduces and
    // the fuzzer's mutations of it continue to explore the region.
    // ---------------------------------------------------------------
    {
        char ply_path[256];
        if (write_tmp("ply", data, size, ply_path)) {
            try {
                pcl::PCLPointCloud2 cloud_blob;
                pcl::PLYReader reader;
                reader.read(ply_path, cloud_blob);
            } catch (...) {
                // swallow
            }
            unlink(ply_path);
        }
    }

    return 0;
}