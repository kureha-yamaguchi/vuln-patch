#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <pcl/io/pcd_io.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 12)
        return 0;

    // Keep the fuzz input intact as the binary body. Its first bytes also
    // control the declarations against which that body is interpreted.
    const unsigned width = data[0];
    const unsigned height = data[3];
    const unsigned points = (data[4] & 1)
        ? (static_cast<unsigned>(data[2]) |
           (static_cast<unsigned>(data[5]) << 8))
        : width * height;

    unsigned field_size[4];
    unsigned count[4];
    char type[4];
    for (unsigned i = 0; i < 4; ++i) {
        field_size[i] = 1u << (data[4 + i] & 3);
        count[i] = 1u + (data[8 + i] & 3);
        type[i] = field_size[i] >= 4 ? 'F' : 'U';
    }

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d.pcd",
                  static_cast<int>(getpid()));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    const int header_result = std::fprintf(
        fp,
        "# .PCD v0.7 - Point Cloud Data file format\n"
        "VERSION 0.7\n"
        "FIELDS x y z intensity\n"
        "SIZE %u %u %u %u\n"
        "TYPE %c %c %c %c\n"
        "COUNT %u %u %u %u\n"
        "WIDTH %u\n"
        "HEIGHT %u\n"
        "VIEWPOINT 0 0 0 1 0 0 0\n"
        "POINTS %u\n"
        "DATA binary\n",
        field_size[0], field_size[1], field_size[2], field_size[3],
        type[0], type[1], type[2], type[3],
        count[0], count[1], count[2], count[3],
        width, height, points);

    const bool written = header_result >= 0 &&
                         std::fwrite(data, 1, size, fp) == size;
    const bool closed = std::fclose(fp) == 0;

    if (written && closed) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PCDReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}