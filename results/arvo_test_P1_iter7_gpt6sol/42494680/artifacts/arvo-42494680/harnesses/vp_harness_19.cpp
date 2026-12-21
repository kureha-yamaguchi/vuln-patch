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
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 20 || size > 65536)
        return 0;

    const unsigned vertex_count = 1 + data[0] % 4;
    const unsigned grid_count = 1 + data[1] % 4;
    const bool extra_double = (data[2] & 1) != 0;
    const bool extra_uchar = (data[2] & 2) != 0;

    std::string header =
        "ply\n"
        "format binary_big_endian 1.0\n"
        "obj_info num_cols 1\n"
        "obj_info num_rows " + std::to_string(grid_count) + "\n"
        "element vertex " + std::to_string(vertex_count) + "\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";
    if (extra_double)
        header += "property double confidence\n";
    if (extra_uchar)
        header += "property uchar intensity\n";
    header +=
        "element range_grid " + std::to_string(grid_count) + "\n"
        "property list uchar int vertex_indices\n"
        "end_header\n";

    std::vector<uint8_t> binary(header.begin(), header.end());
    size_t payload = 3;
    const auto next_byte = [&]() {
        const uint8_t value = data[payload % size];
        ++payload;
        return value;
    };

    const unsigned record_bytes =
        12 + (extra_double ? 8 : 0) + (extra_uchar ? 1 : 0);
    for (unsigned vertex = 0; vertex < vertex_count; ++vertex)
        for (unsigned byte = 0; byte < record_bytes; ++byte)
            binary.push_back(next_byte());

    for (unsigned cell = 0; cell < grid_count; ++cell) {
        binary.push_back(1);  // One big-endian, signed 32-bit vertex reference.
        for (unsigned byte = 0; byte < 4; ++byte)
            binary.push_back(next_byte());  // Preserve the full index range.
    }

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_variant =
        std::fwrite(binary.data(), 1, binary.size(), fp) == binary.size();
    std::fclose(fp);
    if (!wrote_variant) {
        unlink(filename);
        return 0;
    }

    // Exercise the separately exposed header path before reading the
    // constructed big-endian range grid.
    pcl::PLYReader header_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    header_reader.readHeader(filename, header_cloud, origin, orientation,
                             ply_version, data_type, data_idx);

    pcl::PLYReader variant_reader;
    pcl::PCLPointCloud2 variant_cloud;
    variant_reader.read(filename, variant_cloud);

    // Preserve the reference harness's verbatim bytes-to-file mapping for
    // the recorded PoC and its mutations.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    const bool wrote_original = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (wrote_original) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }
    unlink(filename);
    return 0;
}