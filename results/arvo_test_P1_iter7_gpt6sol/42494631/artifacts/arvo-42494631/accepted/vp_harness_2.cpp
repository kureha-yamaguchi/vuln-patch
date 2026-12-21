#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unistd.h>

static bool WriteFile(const char* filename, const void* bytes, size_t size) {
    FILE* fp = std::fopen(filename, "wb");
    if (!fp)
        return false;
    const bool written = std::fwrite(bytes, size, 1, fp) == 1;
    const bool closed = std::fclose(fp) == 0;
    return written && closed;
}

static void ReadHeader(const char* filename) {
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 16 || size > 65536)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Preserve the recorded seed's exact bytes-to-file mapping. readHeader is
    // the distinct public route into the property-definition callbacks.
    if (std::memcmp(data, "ply\n", 4) == 0) {
        if (!WriteFile(filename, data, size))
            return 0;
        ReadHeader(filename);
        unlink(filename);
    }

    // Keep the binary-little-endian vertex dialect fixed while the input
    // controls the ordering and spelling of its unsigned-char properties.
    std::string ply =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n"
        "property float y\n"
        "property float z\n";

    const char* const colors[4] = {"red", "green", "blue", "alpha"};
    const char* const short_names[4] = {"r", "g", "b", "a"};
    const char* const diffuse_names[4] = {
        "diffuse_red", "diffuse_green", "diffuse_blue", "diffuse_alpha"
    };
    unsigned order[4] = {0, 1, 2, 3};

    for (size_t i = 0; i < 4; ++i) {
        const size_t j = i + data[i] % (4 - i);
        const unsigned saved = order[i];
        order[i] = order[j];
        order[j] = saved;
    }

    size_t uchar_count = 0;
    for (size_t i = 0; i < 4; ++i) {
        const unsigned channel = order[i];
        const char* name = colors[channel];
        if (data[8 + i] & 0x80)
            name = (data[12 + i] & 1) ? short_names[channel]
                                      : diffuse_names[channel];
        ply += "property uchar ";
        ply += name;
        ply += '\n';
        ++uchar_count;
    }

    if (data[6] & 1) {
        const char* const extra_names[] = {
            "alpha", "red", "green", "blue", "a", "r", "g", "b",
            "rgba", "rgb", "diffuse_alpha", "opacity"
        };
        ply += "property uchar ";
        ply += extra_names[data[5] % 12];
        ply += '\n';
        ++uchar_count;
    }

    if (data[7] & 1) {
        const size_t name_length = 1 + data[9] % 24;
        const size_t available = size - 16;
        ply += "property uchar ";
        ply.append(reinterpret_cast<const char*>(data + 16),
                   name_length < available ? name_length : available);
        ply += '\n';
        ++uchar_count;
    }

    ply += "end_header\n";
    const size_t body_size = 12 + uchar_count;
    const size_t copied = size < body_size ? size : body_size;
    ply.append(reinterpret_cast<const char*>(data), copied);
    ply.append(body_size - copied, '\0');

    if (WriteFile(filename, ply.data(), ply.size())) {
        ReadHeader(filename);
        unlink(filename);
    }
    return 0;
}