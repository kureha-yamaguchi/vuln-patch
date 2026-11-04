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

// H5: drive PLYReader::read through a vertex element carrying many / duplicate
// color + list properties so that vertexBeginCallback / vertexScalarPropertyCallback
// compute point_step and field offsets from file-controlled declarations, while
// range_grid remapping trusts the vertex count. We carve the vertex count N and
// the range_grid count M from the fuzz bytes, build a header that forces the
// color/list branch, and splice the remaining fuzz bytes as the element data.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling fields explicitly, hand libFuzzer the full range.
    unsigned int N = (unsigned int)data[0] | ((unsigned int)data[1] << 8);  // vertex count
    unsigned int M = (unsigned int)data[2];                                 // range_grid count
    const uint8_t *payload = data + 3;
    size_t payload_size = size - 3;

    // Build a PLY stream in memory, then write once to a fixed path.
    std::string ply;
    ply.reserve(payload_size + 512);

    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "obj_info num_cols ";
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%u\n", (unsigned int)(M ? M : 1));
        ply += buf;
    }
    ply += "obj_info num_rows 1\n";

    // vertex element with color + list properties (the H5 branch).
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "element vertex %u\n", N);
        ply += buf;
    }
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "property uchar red\n";
    ply += "property uchar green\n";
    ply += "property uchar blue\n";
    ply += "property uchar alpha\n";
    ply += "property list uchar float extra\n";

    // range_grid element referencing vertex indices.
    {
        char buf[64];
        std::snprintf(buf, sizeof(buf), "element range_grid %u\n", M);
        ply += buf;
    }
    ply += "property list uchar int vertex_indices\n";
    ply += "end_header\n";

    // Append the fuzz payload as the element data region (ascii records).
    // Keep the PoC's bytes-to-API mapping: raw bytes spliced after header.
    ply.append(reinterpret_cast<const char *>(payload), payload_size);

    // Fixed, fully NUL-terminated filename (avoid sprintf/getpid pitfalls).
    static char filename[64] = {0};
    if (filename[0] == '\0') {
        std::snprintf(filename, sizeof(filename), "/tmp/ply_h5_%d.ply", (int)getpid());
    }

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    if (!ply.empty())
        std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    std::string path(filename);

    // Primary route into the region: PCLPointCloud2 overload.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        try {
            reader.read(path, cloud_blob);
        } catch (...) {
        }
    }

    std::remove(filename);
    return 0;
}