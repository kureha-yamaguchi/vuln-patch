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

// H4: Drive the overflow through vertex properties declared as integer / color
// types ('uchar', 'int', ...) rather than the float32 property in the recorded
// PoC. The same scalarPropertyDefinitionCallback registers callbacks for these
// types that memcpy into cloud_->data at vertex_count_*point_step+offset without
// bounding against the allocation, so an uchar/int-typed PLY whose body yields
// more scalar values than (vertex_count*properties) overflows at a different
// template instantiation / property-name path than the PoC.
//
// We open a NEW ROUTE by:
//  (1) building an integer/color-property PLY container in the harness and
//      driving it through pcl::PLYReader::read AND pcl::PLYReader::readHeader
//      (readHeader is in the 'not yet exercised' region list);
//  (2) still feeding the raw PoC bytes to read() unchanged so the seed anchors.

static void run_ply_bytes(const uint8_t *buf, size_t len)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h4.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) return;
    if (len) fwrite(buf, len, 1, fp);
    fclose(fp);

    // Route A: readHeader (not yet exercised in this set) — allocates
    // cloud_->data from the header dims and begins parsing the body.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0, data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // Route B: full read (the anchored path).
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Anchor: feed the raw bytes to the reader exactly like the reference
    // harness (same mapping, no re-encoding) so the recorded PoC remains valid.
    run_ply_bytes(data, size);

    // ---- Exploration: synthesise an integer/color-property PLY container and
    // splice fuzz bytes into the fields that matter (vertex count + body), so
    // the fuzzer starts inside the uchar/int dialect that drives H4.
    if (size >= 4)
    {
        // Carve a declared vertex count from the first bytes. Give libFuzzer the
        // whole range (do NOT clamp to the real body size): a mismatch between
        // declared count and body token count is exactly what overflows.
        unsigned int declared =
            (unsigned int)data[0] |
            ((unsigned int)data[1] << 8) |
            ((unsigned int)data[2] << 16);
        declared %= 100000u;   // keep allocation sane, still allows mismatch

        // Choose a property-type flavour from a carved byte so mutations can
        // walk uchar / int / mixed layouts -> different callback instantiations.
        unsigned int flavour = data[3] & 0x3;

        std::string hdr;
        hdr += "ply\n";
        hdr += "format ascii 1.0\n";
        hdr += "element vertex " + std::to_string(declared) + "\n";
        switch (flavour) {
            case 0:
                hdr += "property uchar red\n";
                hdr += "property uchar green\n";
                hdr += "property uchar blue\n";
                break;
            case 1:
                hdr += "property int x\n";
                hdr += "property int y\n";
                hdr += "property int z\n";
                break;
            case 2:
                hdr += "property uchar intensity\n";
                hdr += "property int label\n";
                break;
            default:
                hdr += "property uchar red\n";
                hdr += "property uchar green\n";
                hdr += "property uchar blue\n";
                hdr += "property uchar alpha\n";
                break;
        }
        hdr += "end_header\n";

        // Body: derive whitespace-separated integer tokens from the remaining
        // fuzz bytes. The number of tokens is driven by the input, NOT by the
        // declared vertex count -> the unchecked running write offset overflows
        // when tokens exceed declared*properties.
        std::string body;
        body.reserve(size * 4 + 16);
        const uint8_t *p = data + 4;
        size_t plen = size - 4;
        for (size_t i = 0; i < plen; ++i)
        {
            body += std::to_string((int)p[i]);
            body += ((i & 7) == 7) ? '\n' : ' ';
        }
        body += '\n';

        std::string full = hdr + body;
        run_ply_bytes(reinterpret_cast<const uint8_t *>(full.data()),
                      full.size());

        // Also a binary_little_endian flavour of the same integer dialect, so
        // the binary parse_scalar_property branch is exercised with the raw
        // fuzz bytes as the body (another un-hardened callback path).
        std::string bhdr;
        bhdr += "ply\n";
        bhdr += "format binary_little_endian 1.0\n";
        bhdr += "element vertex " + std::to_string(declared) + "\n";
        bhdr += "property uchar red\n";
        bhdr += "property uchar green\n";
        bhdr += "property uchar blue\n";
        bhdr += "property int label\n";
        bhdr += "end_header\n";

        std::string bin = bhdr;
        bin.append(reinterpret_cast<const char *>(data + 4), size - 4);
        run_ply_bytes(reinterpret_cast<const uint8_t *>(bin.data()),
                      bin.size());
    }

    return 0;
}