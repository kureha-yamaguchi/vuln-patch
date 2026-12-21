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
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, 1, size, fp) == size;
    const bool closed = std::fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        return 0;
    }

    pcl::PLYReader reader;

    // Exercise header parsing and the mesh entry point on the original bytes
    // before the PCLPointCloud2 entry point used by the reference harness.
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(filename, header_cloud, origin, orientation,
                      ply_version, data_type, data_idx);

    pcl::PolygonMesh mesh;
    reader.read(filename, mesh);

    pcl::PCLPointCloud2 cloud_blob;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}