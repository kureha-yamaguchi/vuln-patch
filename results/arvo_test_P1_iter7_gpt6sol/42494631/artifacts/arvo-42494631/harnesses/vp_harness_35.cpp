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
    if (size < 5 || size > 65536)
        return 0;

    // Keep the reference harness's raw-file mapping for the anchored call.
    // First, use the same bytes to vary property names and their order in a
    // well-formed binary-little-endian header, reached through readHeader.
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    std::string variant =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";

    static const char *const types[] = {"uchar", "char", "ushort", "float"};
    static const char *const colors[] = {"green", "blue", "alpha", "red"};
    static const char hex[] = "0123456789abcdef";

    variant += "property ";
    variant += types[data[1] & 3];
    variant += " p_";
    for (size_t i = 2; i < size && i < 10; ++i) {
        variant += hex[data[i] >> 4];
        variant += hex[data[i] & 15];
    }
    variant += '\n';

    const unsigned rotation = data[0] & 3;
    for (unsigned i = 0; i < 4; ++i) {
        variant += "property uchar ";
        variant += colors[(i + rotation) & 3];
        variant += '\n';
    }
    variant += "end_header\n";
    variant.append(reinterpret_cast<const char *>(data), size);
    variant.append(32, '\0');

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_variant =
        std::fwrite(variant.data(), variant.size(), 1, fp) == 1;
    std::fclose(fp);

    if (wrote_variant) {
        pcl::PCLPointCloud2 header_cloud;
        pcl::PLYReader header_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 file_version, data_type, data_idx, 0);
    }

    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    const bool wrote_raw = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);

    if (wrote_raw) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}