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

    // Preserve the reference target's byte-for-byte file mapping.
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!written && size != 0) {
        unlink(filename);
        return 0;
    }

    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud_blob;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    // Parse the fuzzed header through a separate public entry point before
    // asking the reader to decode and remap its point records.
    reader.readHeader(filename, cloud_blob, origin, orientation,
                      ply_version, data_type, data_idx);
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}