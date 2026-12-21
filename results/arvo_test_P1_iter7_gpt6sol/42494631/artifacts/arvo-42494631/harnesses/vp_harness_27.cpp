#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ascii_io.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > (1u << 20))
        return 0;

    char ascii_file[256], be_file[256], original_file[256];
    std::snprintf(ascii_file, sizeof(ascii_file), "/tmp/libfuzzer.%d.xyz", getpid());
    std::snprintf(be_file, sizeof(be_file), "/tmp/libfuzzer.%d.be.ply", getpid());
    std::snprintf(original_file, sizeof(original_file), "/tmp/libfuzzer.%d.ply", getpid());

    // Exercise the separate ASCII reader with coordinates derived from this
    // input before either PLY read can encounter the original crash.
    if (FILE *fp = std::fopen(ascii_file, "wb")) {
        bool written = true;
        const size_t rows = 1 + (data[1] & 7);
        for (size_t i = 0; i < rows; ++i) {
            if (std::fprintf(fp, "%u %u %u\n",
                             static_cast<unsigned>(data[(3 * i) % size]),
                             static_cast<unsigned>(data[(3 * i + 1) % size]),
                             static_cast<unsigned>(data[(3 * i + 2) % size])) < 0)
                written = false;
        }
        if (std::fclose(fp) != 0)
            written = false;
        if (written) {
            pcl::ASCIIReader ascii_reader;
            pcl::PCLPointCloud2 ascii_cloud;
            Eigen::Vector4f origin = Eigen::Vector4f::Zero();
            Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
            int version = 0;
            ascii_reader.read(ascii_file, ascii_cloud, origin, orientation,
                              version, 0);
        }
        unlink(ascii_file);
    }

    struct Property {
        const char *type;
        std::string name;
        size_t width;
    };
    std::vector<Property> properties;
    properties.push_back({"float", "x", 4});
    properties.push_back({"float", "y", 4});
    properties.push_back({"float", "z", 4});

    static const char *const types[] = {
        "char", "uchar", "short", "ushort", "int", "uint", "float", "double"
    };
    static const size_t widths[] = {1, 1, 2, 2, 4, 4, 4, 8};
    static const char *const names[] = {
        "alpha", "red", "green", "blue",
        "diffuse_alpha", "diffuse_red", "diffuse_green", "diffuse_blue",
        "rgb", "rgba", "opacity", "r", "g", "b", "a", "intensity"
    };
    static const char *const colors[] = {"alpha", "red", "green", "blue"};

    std::string input_name;
    for (size_t i = 4; i < size && i < 20; ++i) {
        const unsigned char c = data[i];
        input_name += ((c >= 'a' && c <= 'z') ||
                       (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') || c == '_')
                          ? static_cast<char>(c) : '_';
    }
    if (input_name.empty())
        input_name = "field";

    const size_t type_index = data[1] % 8;
    const Property selected = {types[type_index], names[data[2] % 16],
                               widths[type_index]};
    const Property supplied = {"uchar", input_name, 1};

    if ((data[2] & 1) == 0) {
        properties.push_back(selected);
        properties.push_back(supplied);
    }
    for (size_t i = 0; i < 4; ++i)
        properties.push_back({"uchar", colors[(i + (data[0] & 3)) & 3], 1});
    if ((data[2] & 1) != 0) {
        properties.push_back(selected);
        properties.push_back(supplied);
    }

    // Build a binary-big-endian PLY rather than requiring mutations to
    // discover that format. The full byte value controls the vertex count.
    std::string big_endian =
        "ply\nformat binary_big_endian 1.0\nelement vertex ";
    big_endian += std::to_string(static_cast<unsigned>(data[3]));
    big_endian += '\n';
    size_t point_width = 0;
    for (const Property &property : properties) {
        big_endian += "property ";
        big_endian += property.type;
        big_endian += ' ';
        big_endian += property.name;
        big_endian += '\n';
        point_width += property.width;
    }
    big_endian += "end_header\n";

    size_t source = 4;
    const size_t body_size = static_cast<size_t>(data[3]) * point_width;
    for (size_t i = 0; i < body_size; ++i)
        big_endian += static_cast<char>(data[(source++) % size]);

    if (FILE *fp = std::fopen(be_file, "wb")) {
        const bool written =
            std::fwrite(big_endian.data(), big_endian.size(), 1, fp) == 1;
        const bool closed = std::fclose(fp) == 0;
        if (written && closed) {
            pcl::PCLPointCloud2 cloud;
            pcl::PLYReader reader;
            reader.read(be_file, cloud);
        }
        unlink(be_file);
    }

    // Preserve the reference target's exact bytes-to-file mapping for the
    // recorded seed, after the distinct routes above have run.
    if (FILE *fp = std::fopen(original_file, "wb")) {
        const bool written = std::fwrite(data, size, 1, fp) == 1;
        const bool closed = std::fclose(fp) == 0;
        if (written && closed) {
            pcl::PCLPointCloud2 cloud;
            pcl::PLYReader reader;
            reader.read(original_file, cloud);
        }
        unlink(original_file);
    }
    return 0;
}