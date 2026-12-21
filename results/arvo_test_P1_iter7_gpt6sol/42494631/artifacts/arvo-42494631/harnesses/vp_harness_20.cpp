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
    if (size < 9 || size > (1u << 20))
        return 0;

    // Exercise the unsigned-char property-definition callback in ASCII mode
    // before replaying the unmodified input through the reference entry point.
    const char *colors[] = {"alpha", "blue", "green", "red"};
    const char *other_names[] = {
        "alpha", "red", "green", "blue", "diffuse_alpha",
        "diffuse_red", "diffuse_green", "diffuse_blue",
        "rgb", "rgba", "x", "y", "z", "intensity"
    };
    const char *types[] = {
        "uchar", "char", "ushort", "short",
        "uint", "int", "float", "double"
    };

    const char *tmp = colors[0];
    colors[0] = colors[data[0] % 4];
    colors[data[0] % 4] = tmp;
    tmp = colors[1];
    colors[1] = colors[1 + data[1] % 3];
    colors[1 + data[1] % 3] = tmp;
    tmp = colors[2];
    colors[2] = colors[2 + data[2] % 2];
    colors[2 + data[2] % 2] = tmp;

    const size_t extras = data[4] % 5;
    const size_t insertion = data[5] % 5;
    std::string ascii = "ply\nformat ascii 1.0\nelement vertex 1\n";
    size_t properties = 0;

    for (size_t i = 0; i <= 4; ++i) {
        if (i == insertion) {
            for (size_t j = 0; j < extras; ++j) {
                ascii += "property ";
                ascii += types[data[(7 + 3 * j) % size] % 8];
                ascii += " ";
                ascii += other_names[data[(8 + 3 * j) % size] % 14];
                ascii += "\n";
                ++properties;
            }
        }
        if (i < 4) {
            ascii += "property uchar ";
            ascii += colors[i];
            ascii += "\n";
            ++properties;
        }
    }

    ascii += "end_header\n";
    for (size_t i = 0; i < properties; ++i)
        ascii += "0 ";
    ascii += "\n";

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool wrote_ascii =
        std::fwrite(ascii.data(), 1, ascii.size(), fp) == ascii.size();
    std::fclose(fp);
    if (!wrote_ascii) {
        unlink(filename);
        return 0;
    }

    {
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

    // Preserve the reference harness's byte-for-byte file mapping for the
    // recorded PoC and subsequent mutations.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    const bool wrote_input = std::fwrite(data, size, 1, fp) == 1;
    std::fclose(fp);
    if (wrote_input) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }
    unlink(filename);
    return 0;
}