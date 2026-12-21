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

    static const char *const color_names[] = {
        "red", "green", "blue", "alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha",
        "r", "g", "b", "a"
    };

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // First exercise the separate header-reading entry point. Keep the PLY
    // dialect valid while letting the input choose color names and their order.
    const size_t property_count = 1 + data[0] % 12;
    std::string ply =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";
    for (size_t i = 0; i < property_count; ++i) {
        const uint8_t choice = data[(i + 1) % size];
        ply += "property uchar ";
        ply += color_names[choice % 12];
        ply += '\n';
    }
    ply += "end_header\n";
    ply.append(12, '\0'); // One vertex's three float coordinates.
    for (size_t i = 0; i < property_count; ++i)
        ply.push_back(static_cast<char>(data[(i + 1) % size]));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_variant =
        std::fwrite(ply.data(), 1, ply.size(), fp) == ply.size();
    std::fclose(fp);
    if (!wrote_variant) {
        unlink(filename);
        return 0;
    }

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

    // Preserve the reference harness's raw bytes-to-file mapping for the PoC.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    const bool wrote_raw = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (wrote_raw) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}