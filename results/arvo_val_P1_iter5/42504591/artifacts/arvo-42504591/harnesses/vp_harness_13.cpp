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

// H6: duplicate / re-declared 'element vertex'.
//
// Root cause under test: PLYReader sizes cloud_->data once in endHeaderCallback
// from the vertex element count, but the per-vertex callbacks blindly write at
// vertex_count_ * point_step + vertex_offset_before_ with no bound check. A
// header declaring 'element vertex' twice (different counts) makes the resize
// use one count while the body advances vertex_count_ according to another /
// drives writes past data.size().
//
// Route: we build the PLY container ourselves with two 'element vertex' lines,
// carving BOTH counts and the body from the fuzz bytes, then drive the whole
// thing through PLYReader::read (readHeader -> parse -> ply_parser::parse ->
// parse_scalar_property<float> -> vertexScalarPropertyCallback<float>).
//
// We also drive the SAME bytes through a second, independent read into a
// PolygonMesh first, so on a fixed build (where the overflow is gone) real work
// runs through an additional public entry point before the anchored read.

static std::string make_uint(const uint8_t *p, size_t n, unsigned fallback) {
    // Build a decimal count string from up to a few bytes; can be huge or 0.
    unsigned long v = fallback;
    if (n > 0) {
        v = 0;
        size_t take = n < 6 ? n : 6;
        for (size_t i = 0; i < take; ++i)
            v = v * 10u + (p[i] % 10u);
    }
    char buf[32];
    snprintf(buf, sizeof(buf), "%lu", v);
    return std::string(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve the two vertex counts from the first bytes; the fuzzer owns them.
    std::string count1 = make_uint(data, 3, 1);
    std::string count2 = make_uint(data + 3, 3, 9);

    const uint8_t *body = data + 6;
    size_t body_size = size - 6;

    // Assemble the PLY file: two conflicting 'element vertex' declarations.
    std::string ply;
    ply.reserve(body_size + 160);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += count1;
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "element vertex ";
    ply += count2;
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "end_header\n";
    // Splice the fuzz body as the vertex data stream.
    ply.append(reinterpret_cast<const char *>(body), body_size);

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_h6.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // New route: drive the same bytes through the PolygonMesh overload of read
    // first. This exercises a public entry point none of the accepted harnesses
    // call, doing real header/body parsing before the anchored call below.
    {
        pcl::PLYReader mesh_reader;
        pcl::PolygonMesh mesh;
        mesh_reader.read(filename, mesh);
    }

    // Anchored call: the PCLPointCloud2 read path that funnels into
    // vertexScalarPropertyCallback<float>.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}