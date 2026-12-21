#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 12 || size > (1u << 20))
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Preserve the reference harness's exact bytes-to-file mapping.
    FILE *raw = std::fopen(filename, "wb");
    if (!raw)
        return 0;
    const bool raw_written = std::fwrite(data, size, 1, raw) == 1;
    std::fclose(raw);
    if (!raw_written) {
        unlink(filename);
        return 0;
    }

    // Exercise header parsing and range-grid remapping through a separately
    // constructed binary PLY. The vertex reference is not bounded by the
    // declared vertex count.
    const unsigned vertices = 1u + (data[4] & 7u);
    const unsigned properties = 3u + (data[5] & 3u);
    const unsigned cols = 1u + (data[6] & 1u);
    const unsigned rows = 1u + (data[7] & 1u);
    const bool big_endian = (data[0] & 1u) == 0;

    std::string ply = "ply\nformat ";
    ply += big_endian ? "binary_big_endian 1.0\n"
                      : "binary_little_endian 1.0\n";
    ply += "obj_info num_cols " + std::to_string(cols) + "\n";
    ply += "obj_info num_rows " + std::to_string(rows) + "\n";
    ply += "element vertex " + std::to_string(vertices) + "\n";
    ply += "property float x\nproperty float y\nproperty float z\n";
    for (unsigned i = 3; i < properties; ++i)
        ply += "property float extra" + std::to_string(i) + "\n";
    ply += "element range_grid " + std::to_string(cols * rows) + "\n";
    ply += "property list uchar int vertex_indices\nend_header\n";

    ply.append(vertices * properties * 4u, '\0');
    for (unsigned i = 0; i < cols * rows; ++i) {
        ply.push_back('\x01');
        uint32_t index = data[(2u + i) % size];
        if (data[8] & 1u) {
            index = 0;
            for (unsigned j = 0; j < 4; ++j)
                index |= uint32_t(data[(9u + 4u * i + j) % size]) << (8u * j);
        }
        for (unsigned j = 0; j < 4; ++j) {
            const unsigned shift = big_endian ? 8u * (3u - j) : 8u * j;
            ply.push_back(static_cast<char>(index >> shift));
        }
    }

    const std::string grid_filename = std::string(filename) + ".grid";
    FILE *grid = std::fopen(grid_filename.c_str(), "wb");
    if (grid) {
        const bool grid_written =
            std::fwrite(ply.data(), ply.size(), 1, grid) == 1;
        std::fclose(grid);

        if (grid_written) {
            pcl::PLYReader header_reader;
            pcl::PCLPointCloud2 header_cloud;
            Eigen::Vector4f origin(0.f, 0.f, 0.f, 0.f);
            Eigen::Quaternionf orientation(1.f, 0.f, 0.f, 0.f);
            int version = 0;
            int data_type = 0;
            unsigned int data_idx = 0;

            if (header_reader.readHeader(grid_filename, header_cloud,
                                         origin, orientation, version,
                                         data_type, data_idx) == 0) {
                pcl::PLYReader grid_reader;
                pcl::PCLPointCloud2 grid_cloud;
                grid_reader.read(grid_filename, grid_cloud, origin,
                                 orientation, version, 0);
            }
        }
        unlink(grid_filename.c_str());
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}