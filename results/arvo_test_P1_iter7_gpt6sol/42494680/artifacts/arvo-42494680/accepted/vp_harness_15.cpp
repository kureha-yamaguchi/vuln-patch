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
    char original_name[256];
    char binary_name[256];
    std::snprintf(original_name, sizeof(original_name),
                  "/tmp/libfuzzer.%d", getpid());
    std::snprintf(binary_name, sizeof(binary_name),
                  "/tmp/libfuzzer.%d.binary", getpid());

    // Exercise the little-endian range-grid route before the verbatim PoC
    // route. Keep the declared counts and every index byte fuzz-controlled.
    if (size >= 16) {
        const unsigned vertex_count = data[0];
        const unsigned grid_count = data[1];
        const unsigned extra_type = data[2] & 3;
        const unsigned list_seed = data[3];

        const char *extra_property[] = {
            "uchar", "ushort", "float", "double"
        };
        const unsigned extra_width[] = {1, 2, 4, 8};
        const size_t record_width = 12 + extra_width[extra_type];

        std::string binary =
            "ply\n"
            "format binary_little_endian 1.0\n"
            "obj_info num_cols " + std::to_string(grid_count) + "\n"
            "obj_info num_rows 1\n"
            "element vertex " + std::to_string(vertex_count) + "\n"
            "property float x\n"
            "property float y\n"
            "property float z\n"
            "property " + extra_property[extra_type] + " signal\n"
            "element range_grid " + std::to_string(grid_count) + "\n"
            "property list uchar int vertex_indices\n"
            "end_header\n";

        for (unsigned i = 0; i < vertex_count; ++i) {
            for (size_t j = 0; j < record_width; ++j)
                binary.push_back(static_cast<char>(
                    data[(12 + static_cast<size_t>(i) * record_width + j) % size]));
        }

        for (unsigned i = 0; i < grid_count; ++i) {
            const uint8_t count = static_cast<uint8_t>(
                i == 0 ? list_seed : data[(3 + i) % size]);
            binary.push_back(static_cast<char>(count));
            for (unsigned j = 0; j < count; ++j) {
                // Four raw fuzz bytes become one little-endian signed PLY
                // index. Do not reduce the index modulo the vertex count.
                const size_t pos =
                    4 + (4 * (static_cast<size_t>(i) + j)) % (size - 7);
                binary.append(reinterpret_cast<const char *>(data + pos), 4);
            }
        }

        FILE *fp = std::fopen(binary_name, "wb");
        if (fp) {
            const bool written =
                std::fwrite(binary.data(), 1, binary.size(), fp) == binary.size();
            std::fclose(fp);
            if (written) {
                pcl::PLYReader header_reader;
                pcl::PCLPointCloud2 header_cloud;
                Eigen::Vector4f header_origin;
                Eigen::Quaternionf header_orientation;
                int header_version = 0;
                int data_type = 0;
                unsigned int data_idx = 0;
                header_reader.readHeader(binary_name, header_cloud,
                                         header_origin, header_orientation,
                                         header_version, data_type, data_idx);

                pcl::PLYReader binary_reader;
                pcl::PCLPointCloud2 binary_cloud;
                Eigen::Vector4f origin;
                Eigen::Quaternionf orientation;
                int version = 0;
                binary_reader.read(binary_name, binary_cloud, origin,
                                   orientation, version, 0);
            }
            unlink(binary_name);
        }
    }

    // Preserve the reference harness's exact bytes-to-file-to-read mapping.
    FILE *fp = std::fopen(original_name, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(original_name, cloud_blob);
    unlink(original_name);
    return 0;
}