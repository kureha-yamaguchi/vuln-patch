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
    if (size == 0 || size > 65536)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise the unsigned-char property-definition callback through an
    // ASCII header before replaying the input through the reference route.
    // The first property can request a color-field amendment without a
    // preceding property having created that field.
    static const char *const amendment_names[] = {
        "alpha", "blue", "green"
    };
    static const char *const names[] = {
        "red", "green", "blue", "alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "x", "y", "z", "intensity"
    };
    static const char *const types[] = {
        "uchar", "char", "ushort", "short", "uint", "int", "float", "double"
    };

    const auto byte_at = [&](size_t index) -> uint8_t {
        return data[index % size];
    };

    std::string ascii = "ply\nformat ascii 1.0\nelement vertex 1\n";
    ascii += "property uchar ";
    ascii += amendment_names[byte_at(0) % 3];
    ascii += '\n';

    const unsigned int additional = byte_at(1) & 7;
    for (unsigned int i = 0; i < additional; ++i) {
        ascii += "property ";
        ascii += types[byte_at(3 * i + 3) % 8];
        ascii += ' ';
        ascii += names[byte_at(3 * i + 2) % 12];
        ascii += '\n';
    }
    ascii += "end_header\n";
    for (unsigned int i = 0; i <= additional; ++i)
        ascii += "0 ";
    ascii += '\n';

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_ascii =
        std::fwrite(ascii.data(), ascii.size(), 1, fp) == 1;
    std::fclose(fp);

    if (wrote_ascii) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_offset, 0);
    }

    // Preserve the reference harness's byte-for-byte PoC-to-file mapping.
    fp = std::fopen(filename, "wb");
    if (fp) {
        const bool wrote_input = std::fwrite(data, size, 1, fp) == 1;
        std::fclose(fp);
        if (wrote_input) {
            pcl::PCLPointCloud2 cloud;
            pcl::PLYReader reader;
            reader.read(filename, cloud);
        }
    }

    unlink(filename);
    return 0;
}