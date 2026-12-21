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
    if (size < 3 || size > (1u << 20))
        return 0;

    char raw_filename[256];
    char ascii_filename[256];
    std::snprintf(raw_filename, sizeof(raw_filename),
                  "/tmp/libfuzzer.%d", static_cast<int>(getpid()));
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer.%d.ascii", static_cast<int>(getpid()));

    // Preserve the reference harness's mapping of the complete input to a
    // file. Exercise the ASCII header route before reading that file.
    FILE *fp = std::fopen(raw_filename, "wb");
    if (!fp)
        return 0;
    const bool raw_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!raw_written) {
        unlink(raw_filename);
        return 0;
    }

    static const char *const names[] = {
        "x", "red", "blue", "alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "green", "rgb", "rgba", "y",
        "green", "z", "intensity", "x"
    };
    static const char *const types[] = {
        "char", "uchar", "short", "ushort",
        "int", "uint", "float", "double"
    };

    std::string ascii =
        "ply\n"
        "format ascii 1.0\n"
        "element vertex 1\n"
        "property float x\n";

    // The first byte controls the declaration count; subsequent byte pairs
    // independently control each property's name and scalar type.
    const size_t requested = static_cast<size_t>(data[0]) + 1;
    const size_t available = (size - 1) / 2;
    const size_t count = requested < available ? requested : available;
    for (size_t i = 0; i < count; ++i) {
        ascii += "property ";
        ascii += types[data[2 + 2 * i] % 8];
        ascii += ' ';
        ascii += names[data[1 + 2 * i] % 16];
        ascii += '\n';
    }
    ascii += "end_header\n0";
    for (size_t i = 0; i < count; ++i)
        ascii += " 0";
    ascii += '\n';

    fp = std::fopen(ascii_filename, "wb");
    if (fp) {
        const bool ascii_written =
            std::fwrite(ascii.data(), ascii.size(), 1, fp) == 1;
        std::fclose(fp);

        if (ascii_written) {
            pcl::PCLPointCloud2 ascii_cloud;
            pcl::PLYReader ascii_reader;
            Eigen::Vector4f origin;
            Eigen::Quaternionf orientation;
            int file_version = 0;
            int data_type = 0;
            unsigned int data_idx = 0;
            ascii_reader.readHeader(ascii_filename, ascii_cloud, origin,
                                    orientation, file_version, data_type,
                                    data_idx, 0);
        }
        unlink(ascii_filename);
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(raw_filename, cloud_blob);
    unlink(raw_filename);
    return 0;
}