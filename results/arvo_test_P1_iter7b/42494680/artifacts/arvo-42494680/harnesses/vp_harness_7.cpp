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

// H5: drive PLYReader::read through a vertex element carrying many /
// duplicate / color / list properties so that the vertex callbacks
// (vertexBeginCallback / vertexScalarPropertyCallback) write at
// cloud_->data[vertex_count_ * point_step + vertex_offset_before_]
// with a declared count and property layout both chosen by the fuzzer.
//
// We build a well-formed-looking PLY header that selects the vertex
// path with rich properties, splice fuzzer-controlled N (declared
// vertex count) and the payload body, then feed it to the real
// PLYReader::read(path, PCLPointCloud2&) API.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the declared vertex count N from the first 2 bytes.
    // Give libFuzzer the full range (do not clamp to "safe" values):
    // the assumption under test is that the number of vertex records
    // written equals this declared count, so a mismatch between N and
    // the actual body rows is exactly what we want to exercise.
    uint32_t n = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

    // A couple of mode bits from byte 2 to vary which header dialect we
    // emit, so sibling header shapes get explored by mutation.
    uint8_t mode = data[2];

    const uint8_t *body = data + 3;
    size_t body_size = size - 3;

    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";

    char line[128];
    snprintf(line, sizeof(line), "element vertex %u\n", n);
    ply += line;

    // Rich / duplicate / color / list vertex property declarations.
    // Different subsets depending on mode bits so the fuzzer can reach
    // several offset/point_step layouts.
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    if (mode & 0x01) {
        ply += "property uchar red\n";
        ply += "property uchar green\n";
        ply += "property uchar blue\n";
        ply += "property uchar alpha\n";
    }
    if (mode & 0x02) {
        // duplicate names on purpose
        ply += "property float x\n";
        ply += "property float intensity\n";
    }
    if (mode & 0x04) {
        // list property inside the vertex element
        ply += "property list uchar float extra\n";
    }
    if (mode & 0x08) {
        ply += "property double nx\n";
        ply += "property double ny\n";
        ply += "property double nz\n";
    }

    // Optionally add a range_grid element to couple the vertex layout
    // with the range_grid remap region, but keep it header-only shape
    // controlled by the fuzzer body.
    if (mode & 0x10) {
        ply += "element range_grid 1\n";
        ply += "property list uchar int vertex_indices\n";
    }

    ply += "end_header\n";

    // Append the fuzzer-owned body verbatim (ascii vertex rows etc.).
    // No re-encoding: raw payload bytes.
    ply.append(reinterpret_cast<const char *>(body), body_size);

    // Write to a temp file (PLYReader::read takes a path).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h5_%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}