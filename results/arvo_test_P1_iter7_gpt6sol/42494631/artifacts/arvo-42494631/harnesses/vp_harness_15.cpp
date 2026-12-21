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

    static const char *names[] = {
        "alpha", "green", "blue", "diffuse_green",
        "diffuse_blue", "diffuse_alpha", "red", "diffuse_red"
    };
    static const char *types[] = {
        "uchar", "char", "ushort", "short",
        "uint", "int", "float", "double"
    };

    // The first declaration is always dispatched as an unsigned-char property.
    // Its name, the declarations around it, and their order remain fuzzable.
    const std::string target = names[data[0] & 7];
    const unsigned int vertex_count = data[2];
    const unsigned int extra_count = data[3] & 7;

    std::string extras;
    std::string extra_values;
    for (unsigned int i = 0; i < extra_count; ++i) {
        const size_t pos = (4 + 2 * i) % size;
        std::string name;
        if ((data[pos] & 7) == 7) {
            // Supply a token derived from the input, not just dictionary names.
            for (size_t j = 0; j < 12; ++j) {
                const unsigned char c = data[(pos + j + 1) % size];
                name += (c >= 'a' && c <= 'z') ||
                                (c >= 'A' && c <= 'Z') ||
                                (c >= '0' && c <= '9')
                            ? static_cast<char>(c)
                            : '_';
            }
        } else {
            name = names[data[pos] & 7];
        }
        extras += "property ";
        extras += types[data[(pos + 1) % size] & 7];
        extras += " ";
        extras += name;
        extras += "\n";
        extra_values += " 0";
    }

    const bool extras_first = (data[1] & 1) != 0;
    std::string ascii = "ply\nformat ascii 1.0\nelement vertex ";
    ascii += std::to_string(vertex_count);
    ascii += "\n";
    if (extras_first)
        ascii += extras;
    ascii += "property uchar ";
    ascii += target;
    ascii += "\n";
    if (!extras_first)
        ascii += extras;
    ascii += "end_header\n";

    const std::string row = extras_first
        ? "0" + extra_values + " 0\n"
        : "0" + extra_values + "\n";
    for (unsigned int i = 0; i < vertex_count; ++i)
        ascii += row;

    char filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ascii.data(), 1, ascii.size(), fp);
    std::fclose(fp);

    // Take the ASCII-header route before the original input can crash in read().
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_idx, 0);
    }

    // Preserve the reference harness's exact bytes-to-file mapping for the PoC.
    fp = std::fopen(filename, "wb");
    if (fp) {
        std::fwrite(data, size, 1, fp);
        std::fclose(fp);
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }
    unlink(filename);
    return 0;
}