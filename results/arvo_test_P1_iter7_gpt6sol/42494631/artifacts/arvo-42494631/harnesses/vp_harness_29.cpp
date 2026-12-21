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
    if (size < 4 || size > 65536)
        return 0;

    static const int pid = getpid();
    char filename[256];
    char variant_filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", pid);
    sprintf(variant_filename, "/tmp/libfuzzer.%d.variant", pid);

    // Preserve the reference harness's byte-for-byte file input for the PoC.
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_original = fwrite(data, size, 1, fp) == 1;
    fclose(fp);
    if (!wrote_original) {
        unlink(filename);
        return 0;
    }

    // Build a separate, valid binary-little-endian header. The input controls
    // color-property order and supplies an additional scalar-property name.
    std::string extra;
    for (size_t i = 0; i < size && extra.size() < 32; ++i) {
        if (data[i] < 33 || data[i] > 126)
            break;
        extra.push_back(static_cast<char>(data[i]));
    }

    std::string variant =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";

    switch (data[0] & 3) {
        case 0:
            variant += "property uchar red\nproperty uchar green\nproperty uchar blue\n";
            break;
        case 1:
            variant += "property uchar green\nproperty uchar red\nproperty uchar blue\n";
            break;
        case 2:
            variant += "property uchar blue\nproperty uchar red\nproperty uchar green\n";
            break;
        default:
            variant += "property uchar alpha\nproperty uchar red\n"
                       "property uchar green\nproperty uchar blue\n";
            break;
    }

    if (!extra.empty())
        variant += "property uchar " + extra + "\n";
    variant += "end_header\n";

    fp = fopen(variant_filename, "wb");
    if (fp) {
        const bool wrote_variant =
            fwrite(variant.data(), 1, variant.size(), fp) == variant.size() &&
            fwrite(data, size, 1, fp) == 1;
        fclose(fp);

        if (wrote_variant) {
            pcl::PCLPointCloud2 variant_cloud;
            pcl::PLYReader variant_reader;
            Eigen::Vector4f origin;
            Eigen::Quaternionf orientation;
            int file_version = 0;
            int data_type = 0;
            unsigned int data_idx = 0;
            variant_reader.readHeader(variant_filename, variant_cloud, origin,
                                      orientation, file_version, data_type,
                                      data_idx, 0);
        }
        unlink(variant_filename);
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}