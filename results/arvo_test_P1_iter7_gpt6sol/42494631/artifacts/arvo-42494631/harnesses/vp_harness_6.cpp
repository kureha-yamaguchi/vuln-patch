#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 5 || size > 65536)
        return 0;

    static const char *const names[] = {
        "alpha", "red", "green", "blue",
        "diffuse_red", "diffuse_green", "diffuse_blue", "opacity",
        "rgba", "rgb", "green", "blue", "x", "y", "z", "intensity"
    };
    static const char *const types[] = {
        "char", "short", "ushort", "float",
        "uchar", "uint", "double", "int"
    };
    static const unsigned first_name_offsets[] = {0, 2, 3};

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    const size_t property_count = 1 + data[2] % 8;

    // Exercise unsigned-char property definitions in ASCII headers first.
    // Each pass changes which color property can appear before its peers.
    for (unsigned pass = 0; pass < 3; ++pass) {
        FILE *fp = std::fopen(filename, "wb");
        if (!fp)
            return 0;

        std::fprintf(fp, "ply\nformat ascii 1.0\nelement vertex 1\n");
        for (size_t i = 0; i < property_count; ++i) {
            const uint8_t name_byte = data[i == 0 ? 0 : (3 + 2 * (i - 1)) % size];
            const uint8_t type_byte = data[i == 0 ? 1 : (4 + 2 * (i - 1)) % size];
            const unsigned offset = i == 0 ? first_name_offsets[pass] : 0;
            std::fprintf(fp, "property %s %s\n",
                         types[type_byte % 8],
                         names[(name_byte + offset) % 16]);
        }
        std::fputs("end_header\n", fp);
        for (size_t i = 0; i < property_count; ++i)
            std::fputs("0 ", fp);
        std::fputc('\n', fp);
        std::fclose(fp);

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

    // Preserve the reference harness's unchanged bytes-to-file mapping for
    // the recorded input, but enter through readHeader rather than read.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int version = 0;
    int data_type = 0;
    unsigned int data_index = 0;
    reader.readHeader(filename, cloud, origin, orientation,
                      version, data_type, data_index, 0);

    unlink(filename);
    return 0;
}