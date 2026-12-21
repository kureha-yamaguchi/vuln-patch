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
    if (size < 20)
        return 0;

    // Build a separate big-endian PLY. The seed's first grid reference is
    // valid; mutations can select any 32-bit reference.
    const unsigned vertex_count = 1u + data[0];
    const unsigned columns = 1u + (data[0] & 1u);
    const unsigned rows = 1u + (data[3] & 1u);
    const unsigned grid_count = columns * rows;
    const unsigned index_bytes = 1u + (data[0] & 3u);
    const unsigned layout = data[6] & 3u;

    std::string ply =
        "ply\n"
        "format binary_big_endian 1.0\n"
        "obj_info num_cols " + std::to_string(columns) + "\n"
        "obj_info num_rows " + std::to_string(rows) + "\n"
        "element vertex " + std::to_string(vertex_count) + "\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";

    unsigned point_bytes = 12;
    if (layout == 1) {
        ply += "property uchar intensity\n";
        point_bytes += 1;
    } else if (layout == 2) {
        ply += "property double intensity\n";
        point_bytes += 8;
    } else if (layout == 3) {
        ply += "property float intensity\n";
        point_bytes += 4;
    }

    ply += "element range_grid " + std::to_string(grid_count) + "\n"
           "property list uchar int vertex_indices\n"
           "end_header\n";

    // Supply complete, finite vertex records so that the grid references,
    // rather than a truncated binary body, determine the remapping path.
    ply.append(static_cast<size_t>(vertex_count) * point_bytes, '\0');

    for (unsigned cell = 0; cell < grid_count; ++cell) {
        uint32_t index = 0;
        for (unsigned j = 0; j < index_bytes; ++j)
            index = (index << 8) | data[1 + 4 * cell + j];

        ply.push_back('\1');
        for (int shift = 24; shift >= 0; shift -= 8)
            ply.push_back(static_cast<char>(index >> shift));
    }

    char filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), ply.size(), 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 big_endian_cloud;
    pcl::PLYReader big_endian_reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int version = 0;
    big_endian_reader.read(filename, big_endian_cloud, origin, orientation,
                           version, 0);
    unlink(filename);

    // Preserve the reference harness's verbatim bytes-to-file mapping for
    // the recorded PoC and its mutations.
    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}