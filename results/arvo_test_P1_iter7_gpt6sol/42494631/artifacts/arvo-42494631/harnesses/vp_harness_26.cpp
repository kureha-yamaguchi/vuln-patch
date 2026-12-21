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
#include <vector>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8 || size > 65536)
        return 0;

    static const char *const first_names[] = {
        "green", "blue", "alpha", "red"
    };
    static const char *const names[] = {
        "green", "blue", "alpha", "red", "x", "y", "z",
        "nx", "ny", "nz", "diffuse_green", "diffuse_blue", "r"
    };
    static const char *const types[] = {
        "uchar", "char", "ushort", "short",
        "uint", "int", "float", "double"
    };
    static const size_t widths[] = {1, 1, 2, 2, 4, 4, 4, 8};

    const size_t property_count = 1 + data[2] % 7;
    const size_t vertex_count = data[3];  // Preserve the full byte range.

    std::string ply = "ply\nformat binary_big_endian 1.0\n";
    ply += "element vertex " + std::to_string(vertex_count) + "\n";

    size_t property_widths[7];
    size_t vertex_width = 0;
    for (size_t i = 0; i < property_count; ++i) {
        const size_t type_index = i == 0 ? 0 : data[5 + i] % 8;
        const char *name = i == 0
            ? first_names[data[0] & 3]
            : names[data[7 + i] % 13];

        ply += "property ";
        ply += types[type_index];
        ply += " ";
        ply += name;
        ply += "\n";

        property_widths[i] = widths[type_index];
        vertex_width += property_widths[i];
    }
    ply += "end_header\n";

    // File bytes are in big-endian order for each multibyte property.
    size_t input_index = 8;
    ply.reserve(ply.size() + vertex_count * vertex_width);
    for (size_t vertex = 0; vertex < vertex_count; ++vertex) {
        for (size_t property = 0; property < property_count; ++property) {
            for (size_t byte = 0; byte < property_widths[property]; ++byte)
                ply.push_back(static_cast<char>(data[input_index++ % size]));
        }
    }

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d",
                  static_cast<int>(getpid()));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool variant_written =
        std::fwrite(ply.data(), 1, ply.size(), fp) == ply.size();
    std::fclose(fp);
    if (!variant_written) {
        unlink(filename);
        return 0;
    }

    // Exercise header-only parsing as a public entry point before full read.
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 version, data_type, data_offset, 0);
    }
    {
        pcl::PLYReader full_reader;
        pcl::PCLPointCloud2 full_cloud;
        full_reader.read(filename, full_cloud);
    }

    // Retain the reference harness's unchanged bytes-to-file mapping for
    // the recorded PoC, after exercising the big-endian route.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    const bool anchor_written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (anchor_written) {
        pcl::PLYReader anchor_reader;
        pcl::PCLPointCloud2 anchor_cloud;
        anchor_reader.read(filename, anchor_cloud);
    }

    unlink(filename);
    return 0;
}