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

    // Keep a dependent uchar property, but let the input choose its name,
    // position, and the declarations that precede it.
    static const char *dependent_names[] = {
        "green", "blue", "alpha", "diffuse_green"
    };
    static const char *other_names[] = {
        "red", "green", "blue", "alpha",
        "x", "y", "z", "intensity",
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "rgb", "rgba", "normal_x", "normal_y"
    };
    static const char *types[] = {
        "uchar", "char", "short", "ushort",
        "int", "uint", "float", "double"
    };

    const size_t extras = data[1] & 7;
    const size_t dependent_position = data[3] % (extras + 1);
    std::string ascii_ply = "ply\nformat ascii 1.0\nelement vertex 1\n";

    for (size_t i = 0, extra = 0; i <= extras; ++i) {
        if (i == dependent_position) {
            ascii_ply += "property uchar ";
            ascii_ply += dependent_names[data[0] & 3];
        } else {
            const uint8_t name_byte = data[(4 + 2 * extra) % size];
            const uint8_t type_byte = data[(5 + 2 * extra) % size];
            ascii_ply += "property ";
            ascii_ply += types[type_byte & 7];
            ascii_ply += ' ';
            if ((name_byte & 31) < 16)
                ascii_ply += other_names[name_byte & 31];
            else
                ascii_ply += "field_" + std::to_string(name_byte);
            ++extra;
        }
        ascii_ply += '\n';
    }

    ascii_ply += "end_header\n";
    for (size_t i = 0; i <= extras; ++i) {
        if (i)
            ascii_ply += ' ';
        ascii_ply += std::to_string(data[(12 + i) % size]);
    }
    ascii_ply += '\n';

    char ascii_filename[256];
    char filename[256];
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer.%d.ascii", getpid());
    std::snprintf(filename, sizeof(filename),
                  "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(ascii_filename, "wb");
    if (!fp)
        return 0;
    const bool ascii_written =
        std::fwrite(ascii_ply.data(), 1, ascii_ply.size(), fp) ==
        ascii_ply.size();
    std::fclose(fp);
    if (!ascii_written) {
        unlink(ascii_filename);
        return 0;
    }

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        reader.readHeader(ascii_filename, cloud, origin, orientation,
                          version, data_type, data_offset, 0);
    }
    unlink(ascii_filename);

    // Preserve the reference harness's unmodified PoC-to-file mapping.
    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool raw_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (raw_written) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }
    unlink(filename);
    return 0;
}