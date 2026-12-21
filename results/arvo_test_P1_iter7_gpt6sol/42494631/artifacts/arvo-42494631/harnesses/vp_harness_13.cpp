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
    if (size < 4)
        return 0;

    // Exercise the unsigned-char property-definition callback in ASCII PLY
    // before replaying the unchanged input through the reference API route.
    static const char *colors[] = {"green", "blue", "alpha", "red"};
    static const char *names[] = {
        "red", "green", "blue", "alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "x", "y", "z", "nx", "ny", "nz", "rgb", "rgba", "intensity"
    };
    static const char *types[] = {
        "uchar", "char", "short", "ushort", "int", "uint", "float", "double"
    };

    const size_t property_count = 4 + (data[1] % 9);
    const size_t vertex_count = 1 + (data[2] % 2);
    const size_t rotation = data[0] % 4;

    std::string ascii = "ply\nformat ascii 1.0\nelement vertex ";
    ascii += std::to_string(vertex_count);
    ascii += '\n';

    for (size_t i = 0; i < property_count; ++i) {
        ascii += "property ";
        if (i < 4) {
            ascii += "uchar ";
            ascii += colors[(rotation + i) % 4];
        } else {
            ascii += types[data[(3 + 2 * i) % size] % 8];
            ascii += ' ';
            ascii += names[data[(4 + 2 * i) % size] % 17];
        }
        ascii += '\n';
    }
    ascii += "end_header\n";
    for (size_t vertex = 0; vertex < vertex_count; ++vertex) {
        for (size_t i = 0; i < property_count; ++i)
            ascii += "0 ";
        ascii += '\n';
    }

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_ascii =
        std::fwrite(ascii.data(), 1, ascii.size(), fp) == ascii.size();
    std::fclose(fp);

    if (wrote_ascii) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_index = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_index, 0);
    }

    // Preserve the recorded PoC's exact bytes-to-file-to-read mapping.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    const bool wrote_input = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);

    if (wrote_input) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}