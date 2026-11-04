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

// H5: drive PLYReader through a vertex element that declares uchar color/alpha
// properties (red/green/blue/alpha). These register the uint8 vertex color /
// alpha callbacks (vertexColorScalarPropertyCallback / vertexAlphaPropertyCallback)
// which make the SAME unbounded write assumption as the float scalar callback:
//   cloud_->data[vertex_count_ * point_step + vertex_offset_before_]
// The fuzzer owns the declared vertex count N and the body rows, so a
// count/body mismatch (or a body with more rows than allocated) overruns
// the uint8 color/alpha write rather than the float one.
//
// Route differs from the accepted harnesses: those drive read()/readHeader()
// with the PoC's scalar-float layout. Here the header is built so the library
// takes the color/alpha callback registration path, a sibling site.
//
// We build the container (magic/format/header) ourselves and splice the fuzz
// bytes into the count field and the body.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve a declared vertex count from the first 4 bytes. Give the fuzzer
    // the whole range (no clamping to a "safe" value) so the declared count
    // can disagree with the number of body rows actually supplied.
    uint32_t declared =
        (uint32_t)data[0]        |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16)|
        ((uint32_t)data[3] << 24);

    const uint8_t *body = data + 4;
    size_t body_len = size - 4;

    // Build the PLY header that forces the color/alpha uint8 callback path.
    std::string ply;
    ply.reserve(body_len + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char numbuf[32];
        snprintf(numbuf, sizeof(numbuf), "%u", declared);
        ply += numbuf;
    }
    ply += "\n";
    ply += "property uchar red\n";
    ply += "property uchar green\n";
    ply += "property uchar blue\n";
    ply += "property uchar alpha\n";
    ply += "end_header\n";

    // Append the fuzz bytes as the body. The mutator can thus control how many
    // ascii color rows actually appear versus the declared vertex count.
    ply.append(reinterpret_cast<const char *>(body), body_len);

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_h5.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    // Public funnel: read() performs the allocation sized from the header and
    // then consumes the body, advancing vertex_count_ through the uint8
    // color/alpha callbacks.
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}