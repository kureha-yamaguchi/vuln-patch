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

// H1: drive PLYReader through an ascii vertex element that declares a
// 'property list uchar float f'. The list field's element count and
// point_step are fixed from vertex 0 (resize only happens when
// vertex_count_==0). A later vertex with a larger list size causes the
// per-point write offset (vertex_offset_before_) to grow beyond the
// allocated cloud_->data, exercising
// vertexListPropertyBeginCallback / vertexListPropertyContentCallback
// rather than the scalar-only float32 path of the recorded PoC.
//
// This harness fixes the header to force the 'property list' dialect and
// lets the fuzzer own the per-vertex list counts and values in the body,
// so libFuzzer explores the list-callback route from the start.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Build a PLY container that starts inside the 'property list' dialect.
    // The fixed header forces the parser to register the list callbacks,
    // and the fuzz bytes become the body (per-vertex list counts + values).
    static const char header[] =
        "ply\n"
        "format ascii 1.0\n"
        "element vertex 2\n"
        "property list uchar float f\n"
        "end_header\n";

    std::string buf;
    buf.reserve(sizeof(header) - 1 + size + 1);
    buf.append(header, sizeof(header) - 1);

    // Append the fuzz bytes verbatim as the body. The fuzzer controls the
    // list sizes (the leading count on each vertex line) and the float
    // values that follow — deliberately unclamped so a vertex-0 small list
    // followed by a vertex-1 large list can be discovered.
    buf.append(reinterpret_cast<const char *>(data), size);
    // Ensure there is at least a trailing newline so lexing terminates.
    buf.push_back('\n');

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h1.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(buf.data(), 1, buf.size(), fp);
    std::fclose(fp);

    // Public funnel: read() -> readHeader() -> parse() -> ply_parser::parse()
    // -> parse_list_property -> vertexListProperty{Begin,Content}Callback.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}