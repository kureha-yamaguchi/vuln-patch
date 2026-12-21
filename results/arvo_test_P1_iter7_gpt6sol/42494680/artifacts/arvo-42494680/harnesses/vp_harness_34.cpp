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
    if (size > 1024 * 1024)
        return 0;

    char filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    // Exercise the public header-reading entry point on the unchanged input
    // before taking the reference harness's full-read path.
    pcl::PLYReader header_reader;
    pcl::PCLPointCloud2 header_cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    header_reader.readHeader(filename, header_cloud, origin, orientation,
                             version, data_type, data_idx);

    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_blob;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}