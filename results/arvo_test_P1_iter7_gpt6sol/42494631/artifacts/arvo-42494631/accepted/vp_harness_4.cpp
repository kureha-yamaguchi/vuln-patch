#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/ply/ply_parser.h>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5)
        return 0;

    char filename[256];
    char ascii_filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());
    std::snprintf(ascii_filename, sizeof(ascii_filename),
                  "/tmp/libfuzzer.%d.ascii", getpid());

    // Preserve the reference harness's unmodified bytes-to-file mapping.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    // Give the parser a valid ASCII container while letting the input control
    // scalar-property names, types, and declaration order.
    static const char *const names[] = {
        "x", "y", "z", "red", "green", "blue", "alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue",
        "diffuse_alpha", "opacity"
    };
    static const char *const types[] = {"uchar", "char", "float", "int"};
    const size_t property_count = 1 + data[4] % 6;

    std::string ascii = "ply\nformat ascii 1.0\nelement vertex 1\n";
    for (size_t i = 0; i < property_count; ++i) {
        // Keep the first declaration on the unsigned-char callback path.
        const char *type = i == 0 ? "uchar"
                                  : types[data[(5 + i) % size] % 4];
        const char *name = names[data[i % size] % 12];
        ascii += "property ";
        ascii += type;
        ascii += ' ';
        ascii += name;
        ascii += '\n';
    }
    ascii += "end_header\n";
    for (size_t i = 0; i < property_count; ++i) {
        if (i)
            ascii += ' ';
        ascii += '0';
    }
    ascii += '\n';

    fp = std::fopen(ascii_filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(ascii.data(), ascii.size(), 1, fp);
    std::fclose(fp);

    // Exercise the parser as a public entry point before either reader call.
    pcl::io::ply::ply_parser parser;
    parser.parse(ascii_filename);

    // Full-read mode on the ASCII variant tests the missing-field dependency
    // independently of the recorded binary input.
    pcl::PCLPointCloud2 ascii_cloud;
    pcl::PLYReader ascii_reader;
    ascii_reader.read(ascii_filename, ascii_cloud);

    // Retain the recorded PoC's original API route and byte mapping.
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(ascii_filename);
    unlink(filename);
    return 0;
}