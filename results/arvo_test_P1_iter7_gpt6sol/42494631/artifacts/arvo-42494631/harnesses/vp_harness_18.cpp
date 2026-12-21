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
    if (size < 6 || size > 65536)
        return 0;

    // The recorded input selects "alpha" followed by "green", both uchar.
    // Mutations control the number, names, types, and order of declarations.
    static const char *const names[] = {
        "alpha", "green", "red", "r", "g", "b",
        "a", "x", "y", "z", "blue", "intensity"
    };
    static const char *const types[] = {
        "float", "int", "uchar", "double"
    };

    const size_t property_count = 1 + data[0] % 6;
    const size_t vertex_count = 1 + data[5] % 2;

    std::string ascii = "ply\nformat ascii 1.0\nelement vertex ";
    ascii += std::to_string(vertex_count);
    ascii += '\n';

    for (size_t i = 0; i < property_count; ++i) {
        ascii += "property ";
        ascii += types[data[3 + i < size ? 3 + i : size - 1] % 4];
        ascii += ' ';
        ascii += names[data[1 + i < size ? 1 + i : size - 1] % 12];
        ascii += '\n';
    }
    ascii += "end_header\n";
    for (size_t vertex = 0; vertex < vertex_count; ++vertex) {
        for (size_t property = 0; property < property_count; ++property)
            ascii += "0 ";
        ascii += '\n';
    }

    char ascii_filename[256];
    char original_filename[256];
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer.%d.ascii", static_cast<int>(getpid()));
    std::snprintf(original_filename, sizeof(original_filename),
                  "/tmp/libfuzzer.%d", static_cast<int>(getpid()));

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

    // Exercise the ASCII property-definition path before the original input
    // can reach its already-known binary-input crash.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_index = 0;
        reader.readHeader(ascii_filename, cloud, origin, orientation,
                          version, data_type, data_index, 0);
    }
    unlink(ascii_filename);

    // Preserve the reference harness's byte-for-byte mapping for the seed.
    fp = std::fopen(original_filename, "wb");
    if (!fp)
        return 0;
    const bool original_written =
        std::fwrite(data, 1, size, fp) == size;
    std::fclose(fp);
    if (!original_written) {
        unlink(original_filename);
        return 0;
    }

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(original_filename, cloud);
    }
    unlink(original_filename);
    return 0;
}