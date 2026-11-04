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

// H4: reach vertexColorScalarPropertyCallback / integer vertex-property
// callbacks via the PLYReader::readHeader public entry point (distinct from
// read()). We build a PLY container declaring 'property uchar red/green/blue'
// and 'property int ...' so the parser registers the uchar/int scalar
// callbacks, then splice the fuzz bytes into the element count and the body so
// the running write offset overshoots the allocation sized from the header.

static void write_file(const char *fn, const std::string &buf) {
    FILE *fp = fopen(fn, "wb");
    if (!fp) return;
    fwrite(buf.data(), 1, buf.size(), fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_plyh.%d", getpid());

    // --- Route 1 (anchor): keep the reference harness byte-to-API mapping so
    // the recorded PoC still reaches the original crash site, but via the
    // readHeader() entry point rather than read(). ---
    {
        write_file(filename, std::string(reinterpret_cast<const char *>(data), size));

        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0, data_type = 0;
        unsigned int data_idx = 0;
        // readHeader parses the whole header (and for ascii, the body callbacks
        // are driven during parse()), exercising the uncovered readHeader entry.
        reader.readHeader(filename, cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx, 0);
        unlink(filename);
    }

    // --- Route 2 (H4 scaffold): construct a PLY whose header declares uchar
    // and int vertex properties, with a vertex count carved from the fuzz
    // bytes, and a body spliced from the remaining fuzz bytes. This drives the
    // integer/color vertex scalar callbacks, whose writes into cloud_->data use
    // the same unchecked (vertex_count_*point_step + vertex_offset_before_)
    // index as the crash site. ---
    if (size >= 4) {
        // Carve a declared vertex count from the first bytes; give libFuzzer the
        // full range (small counts + many body tokens => overflow).
        unsigned int declared =
            (static_cast<unsigned int>(data[0])) |
            (static_cast<unsigned int>(data[1]) << 8);
        // Keep it bounded enough to allocate but not exhaust memory.
        declared %= 4096u;

        std::string ply;
        ply += "ply\n";
        ply += "format ascii 1.0\n";
        ply += "element vertex ";
        {
            char num[32];
            snprintf(num, sizeof(num), "%u", declared);
            ply += num;
        }
        ply += "\n";
        // uchar color properties -> integer vertex scalar callbacks
        ply += "property uchar red\n";
        ply += "property uchar green\n";
        ply += "property uchar blue\n";
        // int / float properties too, so multiple scalar-type callbacks fire
        ply += "property int quality\n";
        ply += "property float intensity\n";
        ply += "end_header\n";

        // Body: take the remaining fuzz bytes verbatim as whitespace-separated
        // tokens. We do NOT translate them; we append them raw so the token
        // count (how many scalar values parse_scalar_property yields) is fully
        // fuzzer-controlled and can exceed declared*properties.
        ply.append(reinterpret_cast<const char *>(data + 2), size - 2);
        // Ensure a trailing newline / space so the last token parses.
        ply += "\n";

        char filename2[256];
        sprintf(filename2, "/tmp/libfuzzer_plyc.%d", getpid());
        write_file(filename2, ply);

        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        Eigen::Vector4f origin2 = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation2 = Eigen::Quaternionf::Identity();
        int ply_version2 = 0, data_type2 = 0;
        unsigned int data_idx2 = 0;

        // read() (readHeader + body parse) drives the color/int callbacks.
        reader2.read(filename2, cloud_blob2);

        // Also exercise readHeader path for this dialect explicitly.
        reader2.readHeader(filename2, cloud_blob2, origin2, orientation2,
                           ply_version2, data_type2, data_idx2, 0);

        unlink(filename2);
    }

    return 0;
}