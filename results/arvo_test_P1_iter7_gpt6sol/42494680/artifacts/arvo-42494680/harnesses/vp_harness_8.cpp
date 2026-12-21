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
    if (size < 4 || size > (1u << 20))
        return 0;

    const unsigned width = 1u + data[0];
    const unsigned height = 1u + (data[1] & 7u);
    const unsigned field_size = 1u << (data[2] & 3u);
    const unsigned field_count = 1u + (data[3] & 7u);
    const unsigned points = width * height;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer-pcd.%ld",
                  static_cast<long>(getpid()));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    const int header_result = std::fprintf(
        fp,
        "# .PCD v0.7 - Point Cloud Data file format\n"
        "VERSION 0.7\n"
        "FIELDS x y z extra\n"
        "SIZE 4 4 4 %u\n"
        "TYPE F F F U\n"
        "COUNT 1 1 1 %u\n"
        "WIDTH %u\n"
        "HEIGHT %u\n"
        "VIEWPOINT 0 0 0 1 0 0 0\n"
        "POINTS %u\n"
        "DATA binary\n",
        field_size, field_count, width, height, points);

    // Preserve the entire fuzz input, including the recorded seed, as raw
    // binary body bytes. Only the valid PCD header is constructed here.
    const bool written =
        header_result >= 0 && std::fwrite(data, 1, size, fp) == size;
    const bool closed = std::fclose(fp) == 0;

    if (written && closed) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PCDReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}