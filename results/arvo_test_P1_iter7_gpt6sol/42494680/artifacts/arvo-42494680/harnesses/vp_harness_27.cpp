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
    if (size > 1 << 20)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!written && size != 0) {
        unlink(filename);
        return 0;
    }

    pcl::PLYReader reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    // Parse the same file through the header entry point, then use its
    // outputs on the direct read overload before exercising the wrapper.
    if (reader.readHeader(filename, header_cloud, origin, orientation,
                          version, data_type, data_idx) == 0) {
        reader.read(filename, header_cloud, origin, orientation, version);
    }

    pcl::PCLPointCloud2 cloud_blob;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}