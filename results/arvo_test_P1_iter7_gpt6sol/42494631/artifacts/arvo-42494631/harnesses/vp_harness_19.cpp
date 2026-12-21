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
    if (size < 5 || size > 4096)
        return 0;

    // Keep the recorded input's bytes-to-API mapping intact for the final
    // read, but exercise the ASCII property-definition route first.
    char raw_filename[256];
    char ascii_filename[256];
    std::snprintf(raw_filename, sizeof(raw_filename),
                  "/tmp/libfuzzer.%d", static_cast<int>(getpid()));
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer.%d.ascii", static_cast<int>(getpid()));

    static const char *const names[] = {
        "red", "blue", "alpha", "diffuse_red",
        "green", "diffuse_green", "x", "rgb"
    };
    static const char *const types[] = {
        "float", "uchar", "char", "ushort",
        "short", "uint", "int", "double"
    };
    static const char hex[] = "0123456789abcdef";

    std::string ascii = "ply\nformat ascii 1.0\nelement vertex 1\n";
    unsigned int value_count = 0;

    // A preceding non-color field makes a missing color prerequisite a
    // reverse-search failure rather than merely an empty-fields case.
    // The input can also omit that field.
    if ((data[4] & 1) == 0) {
        ascii += "property float x\n";
        ++value_count;
    }

    // data[3] controls the entire 0..255 range of declaration counts.
    // In the recorded seed, data[1] and data[2] select "uchar green"
    // before any "red" declaration; mutations vary names, types and order.
    for (unsigned int i = 0; i < data[3]; ++i) {
        const size_t pos = (1 + 3 * static_cast<size_t>(i)) % size;
        const uint8_t name_byte = data[pos];
        const uint8_t type_byte = data[(pos + 1) % size];

        ascii += "property ";
        ascii += types[type_byte & 7];
        ascii += ' ';

        if ((name_byte & 0x80) == 0) {
            ascii += names[name_byte & 7];
        } else {
            // Preserve arbitrary fuzz bytes as a single valid PLY name
            // token, including bytes that cannot appear literally in a
            // header line.
            ascii += 'u';
            const unsigned int length = 1 + (data[(pos + 2) % size] & 7);
            for (unsigned int j = 0; j < length; ++j) {
                const uint8_t b = data[(pos + 3 + j) % size];
                if ((b >= 'a' && b <= 'z') ||
                    (b >= 'A' && b <= 'Z') ||
                    (b >= '0' && b <= '9') || b == '_') {
                    ascii += static_cast<char>(b);
                } else {
                    ascii += '_';
                    ascii += hex[b >> 4];
                    ascii += hex[b & 15];
                }
            }
        }
        ascii += '\n';
        ++value_count;
    }

    ascii += "end_header\n";
    for (unsigned int i = 0; i < value_count; ++i)
        ascii += "0 ";
    ascii += '\n';

    FILE *fp = std::fopen(ascii_filename, "wb");
    if (!fp)
        return 0;
    const bool ascii_written =
        std::fwrite(ascii.data(), 1, ascii.size(), fp) == ascii.size();
    std::fclose(fp);
    if (!ascii_written) {
        unlink(ascii_filename);
        return 0;
    }

    pcl::PCLPointCloud2 ascii_cloud;
    pcl::PLYReader ascii_reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int file_version = 0;
    int data_type = 0;
    unsigned int data_offset = 0;
    ascii_reader.readHeader(ascii_filename, ascii_cloud, origin, orientation,
                            file_version, data_type, data_offset, 0);
    unlink(ascii_filename);

    fp = std::fopen(raw_filename, "wb");
    if (!fp)
        return 0;
    const bool raw_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!raw_written) {
        unlink(raw_filename);
        return 0;
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(raw_filename, cloud_blob);
    unlink(raw_filename);
    return 0;
}