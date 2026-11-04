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
#include <unistd.h>
#include <string>

// H8: pcl::io::loadPLYFile<pcl::PointXYZ> -> PLYReader::read<PointT> then
// fromPCLPointCloud2. We build a PLY header that takes the range_grid +
// obj_info num_cols/num_rows branch, splicing fuzz-controlled numbers into
// the fields that matter (num_cols, num_rows, vertex count, range_grid count,
// and the grid index payload). The templated loadPLYFile path trusts
// width*height (from obj_info) against the possibly-remapped data size.

static unsigned carve_u32(const uint8_t *data, size_t size, size_t off) {
    unsigned v = 0;
    for (int i = 0; i < 4; ++i) {
        if (off + i < size) v |= ((unsigned)data[off + i]) << (8 * i);
    }
    return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes; the rest is payload spliced in as the
    // range_grid / vertex ascii data.
    if (size < 16) return 0;

    // Carve the controlling fields. Give libFuzzer the whole range but keep
    // the ASCII header small enough that it stays a valid, fast PLY to parse.
    unsigned num_cols  = carve_u32(data, size, 0) % 100000u;   // obj_info num_cols
    unsigned num_rows  = carve_u32(data, size, 4) % 100000u;   // obj_info num_rows
    unsigned n_vert    = carve_u32(data, size, 8) % 64u;       // element vertex N
    unsigned n_grid    = carve_u32(data, size, 12) % 512u;     // element range_grid M

    const uint8_t *payload = data + 16;
    size_t payload_size = size - 16;

    // Build the PLY ASCII document.  The header selects the range_grid branch
    // in PLYReader::read and provides obj_info num_cols/num_rows which
    // fromPCLPointCloud2 later trusts as width/height.
    std::string ply;
    ply.reserve(payload_size + 512);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "obj_info num_cols %u\n", num_cols);
        ply += buf;
        snprintf(buf, sizeof(buf), "obj_info num_rows %u\n", num_rows);
        ply += buf;
    }

    // vertex element: point_step is driven by these properties (x,y,z floats).
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "element vertex %u\n", n_vert);
        ply += buf;
    }
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";

    // range_grid element with a vertex_indices list property.
    {
        char buf[64];
        snprintf(buf, sizeof(buf), "element range_grid %u\n", n_grid);
        ply += buf;
    }
    ply += "property list uchar int vertex_indices\n";
    ply += "end_header\n";

    // Vertex data: n_vert rows of three floats.  Pull magnitudes from payload
    // so the fuzzer can vary them, but keep them well-formed numbers.
    size_t p = 0;
    for (unsigned i = 0; i < n_vert; ++i) {
        int a = (p < payload_size) ? (int)payload[p++] : 0;
        int b = (p < payload_size) ? (int)payload[p++] : 0;
        int c = (p < payload_size) ? (int)payload[p++] : 0;
        char buf[48];
        snprintf(buf, sizeof(buf), "%d %d %d\n", a, b, c);
        ply += buf;
    }

    // range_grid cells.  Each cell: a list-length byte, then that many int
    // indices.  The indices are fuzz-controlled and NOT clamped to [0,n_vert),
    // which is exactly the assumption the range_grid remap makes.  A list
    // length of 0 selects the NaN-fill branch.
    for (unsigned i = 0; i < n_grid; ++i) {
        unsigned len = (p < payload_size) ? (payload[p++] % 5u) : 0u;
        char buf[32];
        snprintf(buf, sizeof(buf), "%u", len);
        ply += buf;
        for (unsigned j = 0; j < len; ++j) {
            // Build a possibly-out-of-range index from up to 4 payload bytes.
            unsigned idx = 0;
            for (int k = 0; k < 4; ++k) {
                if (p < payload_size) idx |= ((unsigned)payload[p++]) << (8 * k);
            }
            // Deliberately feed the raw value (can exceed n_vert, can look
            // negative when reinterpreted) to exercise the unchecked index.
            snprintf(buf, sizeof(buf), " %d", (int)idx);
            ply += buf;
        }
        ply += "\n";
    }

    // Write to a temp file (loadPLYFile wants a path, mirroring the reference
    // harness's file-based bytes-to-API mapping).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_h8.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp) return 0;
    if (fwrite(ply.data(), 1, ply.size(), fp) != ply.size()) {
        fclose(fp);
        unlink(filename);
        return 0;
    }
    fclose(fp);

    // NEW ROUTE: the templated loadPLYFile<PointXYZ> path, which runs
    // read<PointT> -> read(PCLPointCloud2) -> fromPCLPointCloud2.  The second
    // step trusts width*height (from obj_info) against the data vector that
    // the range_grid remap produced.
    pcl::PointCloud<pcl::PointXYZ> cloud;
    pcl::io::loadPLYFile(std::string(filename), cloud);

    // Drive the same parsed state through the PCLPointCloud2 overload too, so
    // on the fixed build the fuzzer keeps exploring both conversion paths.
    {
        pcl::PCLPointCloud2 blob;
        pcl::PLYReader reader;
        if (reader.read(std::string(filename), blob) >= 0) {
            pcl::PointCloud<pcl::PointXYZ> cloud2;
            pcl::fromPCLPointCloud2(blob, cloud2);
        }
    }

    unlink(filename);
    return 0;
}