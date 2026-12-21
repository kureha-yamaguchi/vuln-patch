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
#include <exception>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > (1u << 18))
        return 0;

    // Keep the PCD header structurally valid so mutations reach DATA binary.
    // The original input bytes are written unchanged as the binary body.
    const unsigned width = static_cast<unsigned>(data[0]) + 1;
    const unsigned height = static_cast<unsigned>(data[1] & 15) + 1;
    const unsigned field_sizes[] = {1, 2, 4, 4};
    const unsigned extra_size = field_sizes[data[2] & 3];
    const unsigned extra_count = static_cast<unsigned>(data[3] & 15) + 1;

    char header[512];
    const int header_size = std::snprintf(
        header, sizeof(header),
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
        extra_size, extra_count, width, height, width * height);
    if (header_size < 0 || static_cast<size_t>(header_size) >= sizeof(header))
        return 0;

    char filename[128];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.pcd.%ld",
                  static_cast<long>(getpid()));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    const bool written =
        std::fwrite(header, 1, static_cast<size_t>(header_size), fp) ==
            static_cast<size_t>(header_size) &&
        std::fwrite(data, 1, size, fp) == size;
    const bool closed = std::fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        return 0;
    }

    pcl::PCLPointCloud2 cloud_blob;
    static pcl::PCDReader reader;
    try {
        reader.read(filename, cloud_blob);
    } catch (const std::exception &) {
        // Malformed inputs must not turn parser exceptions into harness aborts.
    }

    unlink(filename);
    return 0;
}