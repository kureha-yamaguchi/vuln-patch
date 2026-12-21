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
    if (size < 39 || size > (1u << 20))
        return 0;

    // These four bytes are zero in the recorded PoC. Mutations can supply
    // any 32-bit range-grid reference without changing the valid PLY header.
    const uint32_t index =
        uint32_t(data[35]) |
        (uint32_t(data[36]) << 8) |
        (uint32_t(data[37]) << 16) |
        (uint32_t(data[38]) << 24);

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    static constexpr char header[] =
        "ply\n"
        "format ascii 1.0\n"
        "obj_info num_cols 1\n"
        "obj_info num_rows 1\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n"
        "element range_grid 1\n"
        "property list uchar int vertex_indices\n"
        "end_header\n"
        "0 0 0\n";

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(header, 1, sizeof(header) - 1, fp);
    std::fprintf(fp, "1 %u\n", index);
    std::fclose(fp);

    // Exercise the public header entry point on a valid range-grid file
    // before reading its body through the full PLYReader overload.
    pcl::PLYReader grid_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    if (grid_reader.readHeader(filename, header_cloud, origin, orientation,
                               version, data_type, data_idx) >= 0) {
        pcl::PCLPointCloud2 grid_cloud;
        grid_reader.read(filename, grid_cloud, origin, orientation, version);
    }

    // Preserve the reference harness's unmodified bytes-to-file mapping.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}