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
    if (size < 8 || size > 65536)
        return 0;

    static const std::string filename = [] {
        char path[128];
        std::snprintf(path, sizeof(path), "/tmp/libfuzzer.%d",
                      static_cast<int>(getpid()));
        return std::string(path);
    }();

    // Keep the binary-little-endian vertex dialect fixed while fuzzing which
    // color property is declared first and the order of subsequent properties.
    static const char *const colors[] = {
        "red", "green", "blue", "diffuse_red",
        "alpha", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "r", "g", "b", "a"
    };

    std::string header =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n";

    const size_t property_count = 1 + data[1] % 7;
    for (size_t i = 0; i < property_count; ++i) {
        header += "property uchar ";
        header += colors[data[i == 0 ? 0 : i + 1] % 12];
        header += '\n';
    }

    // Also permit a property name taken directly from the input, rather than
    // limiting mutations to the color-name table.
    std::string extra_name;
    const size_t start = data[7] % size;
    for (size_t i = start; i < size && extra_name.size() < 24; ++i) {
        const unsigned char c = data[i];
        if (!((c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_'))
            break;
        extra_name += static_cast<char>(c);
    }
    if (!extra_name.empty())
        header += "property uchar " + extra_name + "\n";
    header += "end_header\n";

    FILE *fp = std::fopen(filename.c_str(), "wb");
    if (!fp)
        return 0;
    std::fwrite(header.data(), 1, header.size(), fp);
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0, data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_idx, 0);
    }

    // Preserve the reference harness's exact raw bytes-to-file mapping for
    // the recorded seed, through the distinct public readHeader entry point.
    fp = std::fopen(filename.c_str(), "wb");
    if (!fp) {
        unlink(filename.c_str());
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0, data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_idx, 0);
    }

    unlink(filename.c_str());
    return 0;
}