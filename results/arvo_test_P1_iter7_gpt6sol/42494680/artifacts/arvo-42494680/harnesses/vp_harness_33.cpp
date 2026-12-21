#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > (1u << 20))
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = size == 0 || std::fwrite(data, size, 1, fp) == 1;
    const bool closed = std::fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        return 0;
    }

    pcl::PLYReader header_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    const int header_result = header_reader.readHeader(
        filename, header_cloud, origin, orientation,
        ply_version, data_type, data_idx);

    // Exercise the polygon-mesh entry path before the original cloud path.
    // The header result determines whether that path receives this input.
    if (header_result == 0) {
        pcl::PolygonMesh mesh;
        pcl::PLYReader mesh_reader;
        mesh_reader.read(filename, mesh);
    }

    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader cloud_reader;
    cloud_reader.read(filename, cloud);

    unlink(filename);
    return 0;
}