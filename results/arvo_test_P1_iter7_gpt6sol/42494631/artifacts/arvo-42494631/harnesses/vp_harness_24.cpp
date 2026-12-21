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
    if (size == 0)
        return 0;

    static const char *const names[] = {
        "blue", "green", "alpha", "red",
        "diffuse_blue", "diffuse_green", "diffuse_red", "rgba",
        "rgb", "x", "y", "z", "nx", "ny", "nz", "intensity"
    };
    static const char *const types[] = {
        "uchar", "char", "ushort", "short",
        "uint", "int", "float", "double"
    };

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise the ASCII property-definition path before replaying the
    // unmodified input. The first declaration is always unsigned-char;
    // its name, and the remaining declarations' names, types and order,
    // come from the fuzz input.
    const size_t count = 1 + ((size > 1 ? data[1] : data[0]) & 7);
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    std::fputs("ply\nformat ascii 1.0\nelement vertex 1\n", fp);
    for (size_t i = 0; i < count; ++i) {
        const char *name = names[data[i % size] & 15];
        const char *type = i == 0 ? "uchar"
                                  : types[data[(i + 11) % size] & 7];
        std::fprintf(fp, "property %s %s\n", type, name);
    }
    std::fputs("end_header\n", fp);
    for (size_t i = 0; i < count; ++i)
        std::fprintf(fp, "%u%c",
                     static_cast<unsigned>(data[(i + count) % size]),
                     i + 1 == count ? '\n' : ' ');
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          file_version, data_type, data_idx, 0);
    }

    // Preserve the reference harness's bytes-to-file mapping for the
    // recorded seed and its mutations.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }
    unlink(filename);
    return 0;
}