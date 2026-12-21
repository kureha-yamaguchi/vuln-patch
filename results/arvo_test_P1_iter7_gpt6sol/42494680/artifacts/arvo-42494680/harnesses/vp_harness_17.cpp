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

    // Take the big-endian route before replaying the seed unchanged. The
    // first four fuzz bytes become the first range-grid vertex index.
    const unsigned vertex_count = data[4];
    const unsigned grid_count = data[5];
    const bool columns_first = (data[6] & 1) != 0;
    const unsigned columns = columns_first ? grid_count : 1;
    const unsigned rows = columns_first ? 1 : grid_count;
    const bool extra_double = (data[7] & 1) != 0;
    const bool extra_uchar = (data[7] & 2) != 0;
    const bool extra_float = (data[7] & 4) != 0;

    char dimensions[160];
    std::snprintf(dimensions, sizeof(dimensions),
                  "obj_info num_cols %u\nobj_info num_rows %u\n"
                  "element vertex %u\n",
                  columns, rows, vertex_count);

    std::string variant =
        "ply\n"
        "format binary_big_endian 1.0\n";
    variant += dimensions;
    variant +=
        "property float x\n"
        "property float y\n"
        "property float z\n";
    if (extra_double)
        variant += "property double intensity\n";
    if (extra_uchar)
        variant += "property uchar label\n";
    if (extra_float)
        variant += "property float confidence\n";

    char range_element[64];
    std::snprintf(range_element, sizeof(range_element),
                  "element range_grid %u\n", grid_count);
    variant += range_element;
    variant +=
        "property list uchar int vertex_indices\n"
        "end_header\n";

    const size_t record_size = 12 + (extra_double ? 8 : 0) +
                               (extra_uchar ? 1 : 0) +
                               (extra_float ? 4 : 0);
    for (unsigned i = 0; i < vertex_count; ++i) {
        for (size_t j = 0; j < record_size; ++j)
            variant.push_back(static_cast<char>(
                data[(12 + static_cast<size_t>(i) * record_size + j) % size]));
    }

    for (unsigned i = 0; i < grid_count; ++i) {
        const uint8_t list_count = data[(9 + i) % size] & 3;
        variant.push_back(static_cast<char>(list_count));
        for (unsigned entry = 0; entry < list_count; ++entry) {
            const size_t source = (static_cast<size_t>(i) * 4 +
                                   static_cast<size_t>(entry) * 4) % size;
            for (unsigned byte = 0; byte < 4; ++byte)
                variant.push_back(
                    static_cast<char>(data[(source + byte) % size]));
        }
    }

    char variant_filename[256];
    char original_filename[256];
    std::snprintf(variant_filename, sizeof(variant_filename),
                  "/tmp/libfuzzer.be.%d", getpid());
    std::snprintf(original_filename, sizeof(original_filename),
                  "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(variant_filename, "wb");
    if (!fp)
        return 0;
    const bool variant_written =
        std::fwrite(variant.data(), variant.size(), 1, fp) == 1;
    std::fclose(fp);
    if (!variant_written) {
        unlink(variant_filename);
        return 0;
    }

    pcl::PCLPointCloud2 variant_cloud;
    pcl::PLYReader variant_reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    variant_reader.read(variant_filename, variant_cloud,
                        origin, orientation, ply_version, 0);
    unlink(variant_filename);

    // Preserve the reference harness's verbatim bytes-to-file mapping for
    // the recorded PoC, using a fresh reader as the reference harness does.
    fp = std::fopen(original_filename, "wb");
    if (!fp)
        return 0;
    const bool original_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!original_written) {
        unlink(original_filename);
        return 0;
    }

    pcl::PCLPointCloud2 original_cloud;
    pcl::PLYReader original_reader;
    original_reader.read(original_filename, original_cloud);
    unlink(original_filename);
    return 0;
}