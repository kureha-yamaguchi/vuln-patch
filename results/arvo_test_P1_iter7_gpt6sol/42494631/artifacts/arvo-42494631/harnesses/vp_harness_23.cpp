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

    static const char *const leading_names[] = {
        "alpha", "green", "blue", "red"
    };
    static const char *const names[] = {
        "alpha", "red", "green", "blue", "rgb", "rgba",
        "opacity", "x", "y", "z"
    };
    static const char *const types[] = {
        "uchar", "char", "float", "double", "ushort", "uint"
    };

    // Exercise ASCII property-definition dispatch before the original,
    // unchanged-byte input. Each attempt starts with existing point fields
    // but no color field for a color-property amendment to find.
    for (size_t attempt = 0; attempt < 4; ++attempt) {
        const size_t lead = ((data[0] & 3u) + attempt) & 3u;
        const size_t extra = data[(attempt + 1) % size] % 7u;

        std::string ply =
            "ply\nformat ascii 1.0\n"
            "element vertex 1\n"
            "property float x\n"
            "property float y\n"
            "property float z\n"
            "property uchar ";
        ply += leading_names[lead];
        ply += '\n';

        for (size_t i = 0; i < extra; ++i) {
            ply += "property ";
            ply += types[data[(4 + attempt * 13 + i * 2) % size] % 6u];
            ply += ' ';
            ply += names[data[(5 + attempt * 13 + i * 2) % size] % 10u];
            ply += '\n';
        }

        ply += "end_header\n0 0 0 0";
        for (size_t i = 0; i < extra; ++i)
            ply += " 0";
        ply += '\n';

        FILE *fp = std::fopen(filename, "wb");
        if (!fp)
            return 0;
        const bool written =
            std::fwrite(ply.data(), 1, ply.size(), fp) == ply.size();
        std::fclose(fp);
        if (!written) {
            unlink(filename);
            return 0;
        }

        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_offset, 0);
        unlink(filename);
    }

    // Preserve the reference harness's byte-for-byte mapping for the
    // recorded input, after the distinct ASCII readHeader route has run.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (!written) {
        unlink(filename);
        return 0;
    }

    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(filename, cloud);
    unlink(filename);
    return 0;
}