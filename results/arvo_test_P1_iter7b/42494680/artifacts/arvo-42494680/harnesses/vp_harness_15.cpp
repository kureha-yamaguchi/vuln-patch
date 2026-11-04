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

// Build a PLY file whose element counts / list sizes are fuzzer-controlled,
// splicing the remaining fuzz bytes in as the payload. This drives
// pcl::io::ply::ply_parser::parse() with declared counts that need not match
// the data that follows (the H7 assumption).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve controlling fields from the first bytes.
    // Keep the full range so the fuzzer can push huge / zero counts.
    uint32_t vert_count = 0, grid_count = 0;
    std::memcpy(&vert_count, data, 4);
    std::memcpy(&grid_count, data + 4, 4);
    uint8_t fmt_sel = data[0] & 0x3u;      // choose parser dialect
    uint8_t list_sel = data[1];            // choose list size nibble influence

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    const char *fmt;
    switch (fmt_sel) {
        case 0: fmt = "ascii"; break;
        case 1: fmt = "binary_little_endian"; break;
        case 2: fmt = "binary_big_endian"; break;
        default: fmt = "ascii"; break;
    }

    // Choose a list size type from fuzz byte so the parser reads list counts
    // of varying widths (uchar/ushort/uint/int).
    const char *list_sz_type;
    switch (list_sel & 0x3u) {
        case 0: list_sz_type = "uchar"; break;
        case 1: list_sz_type = "ushort"; break;
        case 2: list_sz_type = "uint"; break;
        default: list_sz_type = "int"; break;
    }

    std::string hdr;
    hdr += "ply\n";
    hdr += "format ";
    hdr += fmt;
    hdr += " 1.0\n";
    hdr += "obj_info num_cols ";
    {
        char nb[32];
        snprintf(nb, sizeof(nb), "%u", (grid_count & 0xffffu));
        hdr += nb;
        hdr += "\nobj_info num_rows ";
        snprintf(nb, sizeof(nb), "%u", ((grid_count >> 16) & 0xffffu));
        hdr += nb;
        hdr += "\n";
    }

    // vertex element with a fuzzer-controlled (possibly huge) count.
    {
        char nb[32];
        snprintf(nb, sizeof(nb), "%u", vert_count);
        hdr += "element vertex ";
        hdr += nb;
        hdr += "\n";
    }
    hdr += "property float x\n";
    hdr += "property float y\n";
    hdr += "property float z\n";

    // range_grid element with a fuzzer-controlled count, list sizes read from
    // the file via list_sz_type.
    {
        char nb[32];
        snprintf(nb, sizeof(nb), "%u", grid_count);
        hdr += "element range_grid ";
        hdr += nb;
        hdr += "\n";
    }
    hdr += "property list ";
    hdr += list_sz_type;
    hdr += " int vertex_indices\n";
    hdr += "end_header\n";

    // Assemble full file: header + raw fuzz payload as the element data.
    std::string file;
    file.reserve(hdr.size() + payload_len);
    file.append(hdr);
    file.append(reinterpret_cast<const char *>(payload), payload_len);

    // Write to a temp file (PLYReader public API takes a path).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/plyfuzz.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(file.data(), 1, file.size(), fp);
    fclose(fp);

    // NEW ROUTE 1: readHeader runs ply_parser::parse over just the header and
    // builds cloud.fields / point_step / width / height from the declared
    // (possibly inconsistent) element counts. No accepted harness calls this.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orient = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orient,
                          ply_version, data_type, data_idx);
    }

    // NEW ROUTE 2: drive the PolygonMesh overload, which parses into the same
    // cloud_/range_grid_ state and repeats the range_grid remapping (H2-style
    // path) through ply_parser::parse with these oversized counts.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(filename, mesh);
    }

    // ANCHOR: finally drive the original PCLPointCloud2 read path, so the
    // recorded PoC still reaches the known site, but only after the new
    // routes above have exercised ply_parser::parse.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}