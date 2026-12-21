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

    // Preserve the reference target's raw bytes-to-file mapping.
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    const bool closed = std::fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        return 0;
    }

    // Parse the same input through the public header entry point before the
    // full read. This exercises a route absent from the reference target.
    pcl::PLYReader header_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    header_reader.readHeader(filename, header_cloud, origin, orientation,
                             ply_version, data_type, data_idx);

    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_blob;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}