#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 24 || size > (1u << 20))
        return 0;

    char grid_filename[256];
    char raw_filename[256];
    std::snprintf(grid_filename, sizeof(grid_filename),
                  "/tmp/pcl_grid_fuzzer.%d", getpid());
    std::snprintf(raw_filename, sizeof(raw_filename),
                  "/tmp/pcl_raw_fuzzer.%d", getpid());

    // Construct a range-grid PLY so the mesh-loading entry point encounters
    // vertex references controlled by the fuzz input.
    FILE *grid = std::fopen(grid_filename, "wb");
    if (!grid)
        return 0;

    const unsigned vertices = 1u + (data[0] & 7u);
    const unsigned cells = 1u + (data[2] & 7u);
    const bool ascii = (data[1] & 2u) != 0;
    const bool big_endian = !ascii && ((data[1] & 1u) != 0);

    std::fprintf(grid, "ply\nformat %s 1.0\n"
                       "element vertex %u\n"
                       "property float x\n"
                       "property float y\n"
                       "property float z\n"
                       "element range_grid %u\n"
                       "property list uchar int vertex_indices\n"
                       "end_header\n",
                 ascii ? "ascii" :
                 big_endian ? "binary_big_endian" : "binary_little_endian",
                 vertices, cells);

    if (ascii) {
        for (unsigned i = 0; i < vertices; ++i)
            std::fputs("0 0 0\n", grid);
        for (unsigned i = 0; i < cells; ++i) {
            uint32_t bits = 0;
            for (unsigned j = 0; j < 4; ++j)
                bits |= uint32_t(data[(16u + 4u * i + j) % size]) << (8u * j);
            int32_t index;
            std::memcpy(&index, &bits, sizeof(index));
            std::fprintf(grid, "1 %d\n", index);
        }
    } else {
        const uint8_t zero_point[12] = {};
        for (unsigned i = 0; i < vertices; ++i)
            std::fwrite(zero_point, 1, sizeof(zero_point), grid);
        for (unsigned i = 0; i < cells; ++i) {
            const uint8_t list_size = 1;
            std::fwrite(&list_size, 1, 1, grid);
            uint8_t index[4];
            for (unsigned j = 0; j < 4; ++j) {
                const unsigned byte = big_endian ? 3u - j : j;
                index[j] = data[(16u + 4u * i + byte) % size];
            }
            std::fwrite(index, 1, sizeof(index), grid);
        }
    }
    std::fclose(grid);

    // This PolygonMesh overload is a separate public route from reading a
    // PCLPointCloud2. Run it before the recorded input's original route.
    pcl::PolygonMesh mesh;
    pcl::io::loadPLYFile(grid_filename, mesh);

    pcl::PCLPointCloud2 grid_cloud;
    pcl::PLYReader reader;
    Eigen::Matrix<float, 4, 1> origin;
    Eigen::Quaternion<float> orientation;
    int version = 0;
    reader.read(grid_filename, grid_cloud, origin, orientation, version, 0);
    unlink(grid_filename);

    // Preserve the reference harness's exact bytes-to-file mapping for the
    // recorded PoC; only the preceding route is constructed.
    FILE *raw = std::fopen(raw_filename, "wb");
    if (!raw)
        return 0;
    std::fwrite(data, size, 1, raw);
    std::fclose(raw);

    pcl::PCLPointCloud2 raw_cloud;
    reader.read(raw_filename, raw_cloud);
    unlink(raw_filename);
    return 0;
}