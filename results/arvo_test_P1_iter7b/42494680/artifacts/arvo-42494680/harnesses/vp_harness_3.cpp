#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

// H4: drive PLYReader through a range_grid whose property list uses unusual
// size/index types, exercising rangeImageBeginCallback / rangeImageListCallback.
//
// The fuzz bytes own the list declaration's size-type and index-type tokens,
// the range_grid count M, the vertex count N, and the index values. We splice
// those into a fixed, valid-enough PLY scaffold so the library takes the
// range_grid branch, then feed the resulting buffer through the public
// PLYReader::read(path, PCLPointCloud2&) and readHeader() entry points —
// readHeader() is a route none of the accepted harnesses take.

static const char *kSizeTypes[] = {
    "uchar", "uint8", "uint", "uint32", "ushort", "uint16", "char", "int"
};
static const char *kIdxTypes[] = {
    "uint", "int", "uint32", "int32", "ushort", "short", "uchar", "char"
};

static const char *pick(const char *const *tab, int n, uint8_t b) {
    return tab[b % n];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve controlling fields from the first bytes (full range, unclamped).
    const char *size_type = pick(kSizeTypes,
                                 sizeof(kSizeTypes) / sizeof(kSizeTypes[0]),
                                 data[0]);
    const char *idx_type  = pick(kIdxTypes,
                                 sizeof(kIdxTypes) / sizeof(kIdxTypes[0]),
                                 data[1]);

    unsigned vertex_count = data[2];                       // declared vertices N
    unsigned range_count  = (unsigned)data[3] + 1;         // range_grid cells M (>=1)
    unsigned num_cols     = ((unsigned)data[4] << 8) | data[5];
    unsigned num_rows     = (data[6] == 0) ? 1u : data[6];
    uint8_t  fmt_sel      = data[7];

    // The remainder is the payload used to generate index values etc.
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // Choose an ascii or binary_little_endian format (binary exercises the
    // alternative parser path that delivers the indices to the callbacks).
    bool ascii = (fmt_sel & 1) == 0;

    std::string hdr;
    hdr += "ply\n";
    hdr += ascii ? "format ascii 1.0\n"
                 : "format binary_little_endian 1.0\n";
    {
        char buf[128];
        snprintf(buf, sizeof(buf), "obj_info num_cols %u\n", num_cols);
        hdr += buf;
        snprintf(buf, sizeof(buf), "obj_info num_rows %u\n", num_rows);
        hdr += buf;
        snprintf(buf, sizeof(buf), "element vertex %u\n", vertex_count);
        hdr += buf;
    }
    hdr += "property float x\n";
    hdr += "property float y\n";
    hdr += "property float z\n";
    {
        char buf[128];
        snprintf(buf, sizeof(buf), "element range_grid %u\n", range_count);
        hdr += buf;
        // The fuzz-chosen size/index types drive rangeImageBeginCallback /
        // rangeImageListCallback selection.
        snprintf(buf, sizeof(buf),
                 "property list %s %s vertex_indices\n", size_type, idx_type);
        hdr += buf;
    }
    hdr += "end_header\n";

    std::string body;

    if (ascii) {
        // Vertex records.
        for (unsigned i = 0; i < vertex_count && i < 4096; ++i) {
            body += "0 0 0\n";
        }
        // range_grid cells: each is "<len> <idx...>".
        // Pull list length and indices from the payload so empty cells and
        // out-of-range / negative indices both occur.
        size_t p = 0;
        for (unsigned i = 0; i < range_count && i < 8192; ++i) {
            uint8_t lb = payload_len ? payload[p++ % payload_len] : 0;
            unsigned len = lb % 4;   // 0..3 (0 selects empty-cell branch)
            char lbuf[32];
            snprintf(lbuf, sizeof(lbuf), "%u", len);
            body += lbuf;
            for (unsigned k = 0; k < len; ++k) {
                // Build a (possibly huge / negative) index from payload bytes.
                int32_t v = 0;
                for (int bb = 0; bb < 4; ++bb)
                    v |= (int32_t)(payload_len ? payload[p++ % payload_len] : 0) << (bb * 8);
                char ibuf[32];
                snprintf(ibuf, sizeof(ibuf), " %d", v);
                body += ibuf;
            }
            body += "\n";
        }
    } else {
        // Binary little-endian body.
        // Vertex records: 3 floats = 12 bytes each.
        for (unsigned i = 0; i < vertex_count && i < 4096; ++i) {
            float f[3] = {0.f, 0.f, 0.f};
            body.append(reinterpret_cast<const char *>(f), sizeof(f));
        }
        // range_grid cells: a size-type-sized count followed by idx-type-sized
        // indices. We emit 1-byte counts (uchar-style) and 4-byte indices
        // (uint/int style). The declared types may differ, which itself probes
        // the callbacks' type assumptions; the raw bytes still drive them.
        size_t p = 0;
        for (unsigned i = 0; i < range_count && i < 8192; ++i) {
            uint8_t len8 = payload_len ? (payload[p++ % payload_len] % 4) : 0;
            body.push_back((char)len8);
            for (unsigned k = 0; k < len8; ++k) {
                for (int bb = 0; bb < 4; ++bb)
                    body.push_back((char)(payload_len ? payload[p++ % payload_len] : 0));
            }
        }
    }

    std::string full = hdr + body;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(full.data(), 1, full.size(), fp);
    fclose(fp);

    // Route 1: readHeader — a public entry point not exercised by the accepted
    // harnesses. This parses the header (field/offset/point_step setup) along
    // the range_grid declaration path before any data callbacks fire.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 ply_version, data_type, data_idx);
    }

    // Route 2: full read, which drives rangeImageBeginCallback /
    // rangeImageListCallback with the fuzz-chosen list types and the
    // range_grid post-processing (the anchored crash site).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}