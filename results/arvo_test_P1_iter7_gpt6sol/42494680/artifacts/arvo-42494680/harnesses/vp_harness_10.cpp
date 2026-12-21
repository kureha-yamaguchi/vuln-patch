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
    if (size < 3)
        return 0;

    // Keep the header syntactically valid so execution reaches the binary
    // body reader. The remaining fuzz bytes are the unmodified binary body.
    const unsigned width = 1u + data[0];
    const unsigned height = 1u + data[1];
    const unsigned points = width * height;
    const unsigned sx = (data[2] & 1u) ? 8u : 4u;
    const unsigned sy = (data[2] & 2u) ? 8u : 4u;
    const unsigned sz = (data[2] & 4u) ? 8u : 4u;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    const int header_result = std::fprintf(
        fp,
        "# .PCD v0.7 - Point Cloud Data file format\n"
        "VERSION 0.7\n"
        "FIELDS x y z\n"
        "SIZE %u %u %u\n"
        "TYPE F F F\n"
        "COUNT 1 1 1\n"
        "WIDTH %u\n"
        "HEIGHT %u\n"
        "VIEWPOINT 0 0 0 1 0 0 0\n"
        "POINTS %u\n"
        "DATA binary\n",
        sx, sy, sz, width, height, points);

    const size_t body_size = size - 3;
    const bool written =
        header_result >= 0 &&
        std::fwrite(data + 3, 1, body_size, fp) == body_size;
    const bool closed = std::fclose(fp) == 0;
    if (!written || !closed) {
        unlink(filename);
        return 0;
    }

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PCDReader reader;
    try {
        reader.read(filename, cloud_blob);
    } catch (const std::exception &) {
        // Rejected inputs are not findings.
    }

    unlink(filename);
    return 0;
}