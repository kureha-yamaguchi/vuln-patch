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

namespace {

std::string propertyName(const uint8_t* data, size_t size, size_t index) {
    static const char* const names[] = {
        "alpha", "blue", "green", "red",
        "diffuse_alpha", "diffuse_blue", "diffuse_green", "diffuse_red"
    };

    const uint8_t selector = data[index];
    if ((selector & 0x80) != 0) {
        const size_t start = 16 + index * 24;
        if (start < size) {
            size_t length = 1 + data[8 + index] % 24;
            if (length > size - start)
                length = size - start;
            return std::string(reinterpret_cast<const char*>(data + start),
                               length);
        }
    }
    return names[selector % 8];
}

bool writeFile(const char* filename, const uint8_t* data, size_t size) {
    FILE* fp = std::fopen(filename, "wb");
    if (!fp)
        return false;
    const bool written = std::fwrite(data, 1, size, fp) == size;
    const bool closed = std::fclose(fp) == 0;
    return written && closed;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 12 || size > 262144)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise header-only reading first. The fixed container reaches the
    // binary-little-endian vertex callbacks; input bytes choose the color
    // property names and their declaration order.
    std::string variant =
        "ply\n"
        "format binary_little_endian 1.0\n"
        "element vertex 1\n"
        "property float x\n";
    for (size_t i = 0; i < 4; ++i) {
        variant += "property uchar ";
        variant += propertyName(data, size, i);
        variant += '\n';
    }
    variant += "end_header\n";
    variant.append(reinterpret_cast<const char*>(data), size);

    if (!writeFile(filename,
                   reinterpret_cast<const uint8_t*>(variant.data()),
                   variant.size())) {
        unlink(filename);
        return 0;
    }

    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_index = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          file_version, data_type, data_index, 0);
    }

    // Preserve the reference target's unmodified bytes-to-file mapping for
    // the recorded seed, after the distinct header-only route has run.
    if (writeFile(filename, data, size)) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }
    unlink(filename);
    return 0;
}