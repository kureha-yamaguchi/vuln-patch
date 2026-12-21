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

static bool WriteFile(const char* filename, const uint8_t* bytes, size_t size) {
    FILE* fp = fopen(filename, "wb");
    if (!fp)
        return false;
    const bool written = size == 0 || fwrite(bytes, 1, size, fp) == size;
    const bool closed = fclose(fp) == 0;
    return written && closed;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise the separate public header-reading entry point first, using
    // input-controlled coordinate declaration order without a color dependency.
    const char* coordinates[] = {"x", "y", "z"};
    const size_t rotation = size ? data[0] % 3 : 0;
    std::string baseline = "ply\nformat ascii 1.0\nelement vertex 1\n";
    for (size_t i = 0; i < 3; ++i) {
        baseline += "property float ";
        baseline += coordinates[(i + rotation) % 3];
        baseline += '\n';
    }
    baseline += "end_header\n0 0 0\n";

    if (!WriteFile(filename,
                   reinterpret_cast<const uint8_t*>(baseline.data()),
                   baseline.size()))
        return 0;
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_offset = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_offset, 0);
    }

    // Full-read ASCII route: the fuzz bytes choose a dependent uchar property
    // and whether either potential predecessor was declared before it.
    const char* dependent[] = {
        "green", "blue", "alpha",
        "diffuse_green", "diffuse_blue", "diffuse_alpha"
    };
    std::string ascii =
        "ply\nformat ascii 1.0\nelement vertex 1\n"
        "property float x\nproperty float y\nproperty float z\n";
    size_t color_properties = 0;
    auto add_color = [&](const char* name) {
        ascii += "property uchar ";
        ascii += name;
        ascii += '\n';
        ++color_properties;
    };

    if (size && (data[0] & 1))
        add_color("red");
    if (size && (data[0] & 2))
        add_color("diffuse_red");
    add_color(dependent[size > 1 ? data[1] % 6 : 0]);
    if (size > 2 && (data[2] & 1))
        add_color("red");
    if (size > 2 && (data[2] & 2))
        add_color("diffuse_red");

    ascii += "end_header\n0 0 0";
    for (size_t i = 0; i < color_properties; ++i)
        ascii += " 0";
    ascii += '\n';

    if (!WriteFile(filename,
                   reinterpret_cast<const uint8_t*>(ascii.data()),
                   ascii.size())) {
        unlink(filename);
        return 0;
    }
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    // Preserve the reference harness's unchanged bytes-to-file-to-read mapping
    // for the recorded PoC and its mutations.
    if (WriteFile(filename, data, size)) {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }
    unlink(filename);
    return 0;
}