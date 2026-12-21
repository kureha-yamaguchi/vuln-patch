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

    size_t cursor = 0;
    auto take = [&]() -> uint8_t {
        const uint8_t value = data[cursor % size];
        ++cursor;
        return value;
    };

    const char *names[] = {
        "red", "green", "blue", "alpha", "diffuse_red",
        "diffuse_green", "diffuse_blue", "rgb", "rgba",
        "x", "y", "z", "nx", "ny", "nz"
    };
    const char *types[] = {
        "uchar", "char", "float", "int",
        "uint", "double", "short", "ushort"
    };

    const unsigned property_count = 1u + take() % 8u;
    const unsigned alpha_slot = take() % (property_count + 1u);

    std::string ply = "ply\nformat ascii 1.0\nelement vertex 1\n"
                      "property float x\n";
    std::string values = "0";

    auto add_property = [&](const char *type, const std::string &name) {
        ply += "property ";
        ply += type;
        ply += " ";
        ply += name;
        ply += "\n";
        values += " 1";
    };

    for (unsigned i = 0; i <= property_count; ++i) {
        if (i == alpha_slot)
            add_property("uchar", "alpha");
        if (i == property_count)
            break;

        const uint8_t selector = take();
        std::string name;
        if (selector % (sizeof(names) / sizeof(names[0]) + 1u) ==
            sizeof(names) / sizeof(names[0])) {
            name = "f";
            const unsigned length = 1u + take() % 12u;
            for (unsigned j = 0; j < length; ++j)
                name += static_cast<char>('a' + take() % 26u);
        } else {
            name = names[selector % (sizeof(names) / sizeof(names[0]) + 1u)];
        }

        const char *type = types[take() % (sizeof(types) / sizeof(types[0]))];
        add_property(type, name);
    }

    ply += "end_header\n";
    ply += values;
    ply += "\n";

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    auto read_header = [&](const char *bytes, size_t length) -> bool {
        FILE *fp = std::fopen(filename, "wb");
        if (!fp)
            return false;
        const bool written = std::fwrite(bytes, 1, length, fp) == length;
        const bool closed = std::fclose(fp) == 0;
        if (!written || !closed) {
            unlink(filename);
            return false;
        }

        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        {
            pcl::PLYReader reader;
            reader.readHeader(filename, cloud, origin, orientation,
                              version, data_type, data_offset, 0);
        }
        unlink(filename);
        return true;
    };

    // Exercise the ASCII property-definition route before the unchanged seed.
    if (!read_header(ply.data(), ply.size()))
        return 0;
    read_header(reinterpret_cast<const char *>(data), size);
    return 0;
}