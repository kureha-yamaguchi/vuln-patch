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
    if (size < 5 || size > 8192)
        return 0;

    static const char *const names[] = {
        "alpha", "green", "blue", "red",
        "r", "g", "b", "diffuse_alpha",
        "diffuse_green", "diffuse_blue", "diffuse_red", "a",
        "x", "y", "z", "rgba"
    };
    static const char *const types[] = {"char", "float", "uchar", "uchar"};

    const size_t property_count = 1 + data[2] % 8;
    std::string ascii = "ply\nformat ascii 1.0\nelement vertex 1\n";

    for (size_t i = 0; i < property_count; ++i) {
        std::string name = names[data[i] % 16];
        if (data[(16 + i) % size] & 0x80) {
            name.clear();
            const size_t length = 1 + data[(24 + i) % size] % 16;
            for (size_t j = 0; j < length; ++j) {
                const unsigned char c = data[(32 + i * 16 + j) % size];
                name += ((c >= 'a' && c <= 'z') ||
                         (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') || c == '_')
                            ? static_cast<char>(c) : '_';
            }
        }
        ascii += "property ";
        ascii += types[data[(3 + i) % size] & 3];
        ascii += " ";
        ascii += name;
        ascii += "\n";
    }
    ascii += "end_header\n";
    for (size_t i = 0; i < property_count; ++i)
        ascii += "0 ";
    ascii += "\n";

    char ascii_filename[256];
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer-ascii.%d", getpid());
    FILE *fp = std::fopen(ascii_filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ascii.data(), 1, ascii.size(), fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(ascii_filename, cloud, origin, orientation,
                          version, data_type, data_idx, 0);
    }
    unlink(ascii_filename);

    // Preserve the reference target's unchanged bytes-to-file mapping as
    // a second route, after the ASCII readHeader route has run.
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}