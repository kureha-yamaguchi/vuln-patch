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
    if (size == 0 || size > (1u << 20))
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d",
                  static_cast<int>(getpid()));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!written) {
        unlink(filename);
        return 0;
    }

    pcl::PLYReader reader;

    // Parse the fuzzed file through the public header entry point first,
    // then exercise a full read on the same reader instance.
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    reader.readHeader(filename, header_cloud, origin, orientation,
                      version, data_type, data_idx, 0);

    pcl::PCLPointCloud2 cloud;
    const int result = reader.read(filename, cloud, origin, orientation,
                                   version, 0);
    if (result == 0) {
        pcl::PCLPointCloud2 second_cloud;
        reader.read(filename, second_cloud, origin, orientation, version, 0);
    }

    unlink(filename);
    return 0;
}