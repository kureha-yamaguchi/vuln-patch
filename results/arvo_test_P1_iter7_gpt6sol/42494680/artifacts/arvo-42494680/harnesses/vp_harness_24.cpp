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
    char offset_filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    std::snprintf(offset_filename, sizeof(offset_filename),
                  "/tmp/libfuzzer.%d.offset", getpid());

    // Exercise the explicit nonzero-offset read path with the input bytes
    // unchanged at the offset.
    constexpr char padding[] = "PCL-offset-probe";
    constexpr int offset = sizeof(padding) - 1;

    FILE *fp = std::fopen(offset_filename, "wb");
    if (!fp)
        return 0;
    bool written = std::fwrite(padding, 1, offset, fp) ==
                   static_cast<size_t>(offset);
    if (written)
        written = std::fwrite(data, 1, size, fp) == size;
    std::fclose(fp);
    if (!written) {
        unlink(offset_filename);
        return 0;
    }

    pcl::PCLPointCloud2 offset_cloud;
    pcl::PLYReader offset_reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    offset_reader.read(offset_filename, offset_cloud, origin, orientation,
                       ply_version, offset);
    unlink(offset_filename);

    // Preserve the reference harness's raw bytes-to-file mapping as the
    // anchored call, after the distinct offset path has run.
    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    written = std::fwrite(data, 1, size, fp) == size;
    std::fclose(fp);
    if (!written) {
        unlink(filename);
        return 0;
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}