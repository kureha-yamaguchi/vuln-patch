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
    if (size < 8)
        return 0;

    static const char *const dependent_names[] = {
        "green", "blue", "alpha", "diffuse_green",
        "diffuse_blue", "diffuse_alpha", "red", "diffuse_red"
    };
    static const char *const names[] = {
        "red", "green", "blue", "alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "x", "y", "z", "nx", "ny", "nz", "rgb", "rgba"
    };
    static const char *const types[] = {
        "char", "uchar", "short", "ushort",
        "int", "uint", "float", "double"
    };

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Take the ASCII route first. The first declaration is always an
    // unsigned-char property, but its name is selected by the fuzz input.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    const unsigned count = 1u + data[1] % 16u;
    std::fprintf(fp, "ply\nformat ascii 1.0\nelement vertex 1\n");
    std::fprintf(fp, "property uchar %s\n",
                 dependent_names[data[0] % 8u]);

    size_t cursor = 2;
    for (unsigned i = 1; i < count; ++i) {
        const char *type = types[data[cursor++ % size] % 8u];
        const uint8_t choice = data[cursor++ % size];
        std::string name;

        if (choice % 4u != 0) {
            name = names[choice % 16u];
        } else {
            const unsigned length = 1u + data[cursor++ % size] % 12u;
            for (unsigned j = 0; j < length; ++j) {
                const uint8_t c = data[cursor++ % size];
                name += ((c >= 'a' && c <= 'z') ||
                         (c >= 'A' && c <= 'Z') ||
                         (c >= '0' && c <= '9') || c == '_')
                            ? static_cast<char>(c) : '_';
            }
        }
        std::fprintf(fp, "property %s %s\n", type, name.c_str());
    }

    std::fprintf(fp, "end_header\n");
    for (unsigned i = 0; i < count; ++i)
        std::fprintf(fp, "0%c", i + 1 == count ? '\n' : ' ');
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          file_version, data_type, data_idx, 0);
    }
    unlink(filename);

    // Preserve the reference target's unchanged bytes-to-file mapping as
    // a second, anchored read, after the ASCII property callbacks ran.
    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          file_version, data_type, data_idx, 0);
    }
    unlink(filename);
    return 0;
}