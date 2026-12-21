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
    if (size < 10)
        return 0;

    // Exercise the binary PCD body reader before the original PLY route.
    // The header is valid for the seed; mutations can vary dimensions,
    // point counts, field widths, and the length of the raw body.
    const unsigned width = data[0];
    const unsigned height = data[1];
    const unsigned points =
        (data[4] & 1) ? data[2] : width * height;
    const unsigned size_x = (data[5] & 1) ? 8 : 4;
    const unsigned size_y = (data[6] & 1) ? 8 : 4;
    const unsigned size_z = (data[7] & 1) ? 8 : 4;
    const unsigned count_x = 1 + (data[8] & 3);

    char pcd_filename[256];
    std::snprintf(pcd_filename, sizeof(pcd_filename),
                  "/tmp/libfuzzer-pcd.%d.pcd", getpid());

    FILE *fp = std::fopen(pcd_filename, "wb");
    if (fp) {
        const int header_length = std::fprintf(
            fp,
            "# .PCD v0.7 - Point Cloud Data file format\n"
            "VERSION 0.7\n"
            "FIELDS x y z\n"
            "SIZE %u %u %u\n"
            "TYPE F F F\n"
            "COUNT %u 1 1\n"
            "WIDTH %u\n"
            "HEIGHT %u\n"
            "POINTS %u\n"
            "DATA binary\n",
            size_x, size_y, size_z, count_x, width, height, points);
        const size_t body_size = size - 10;
        const bool written =
            header_length > 0 &&
            std::fwrite(data + 10, 1, body_size, fp) == body_size;
        const bool closed = std::fclose(fp) == 0;

        if (written && closed) {
            pcl::PCLPointCloud2 pcd_cloud;
            pcl::PCDReader pcd_reader;
            pcd_reader.read(pcd_filename, pcd_cloud);
        }
        unlink(pcd_filename);
    }

    // Preserve the reference target's raw bytes-to-file mapping for the
    // recorded PLY seed, after the distinct PCD route has run.
    char filename[256];
    std::sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, size, 1, fp) == 1;
    const bool closed = std::fclose(fp) == 0;

    if (written && closed) {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }
    unlink(filename);
    return 0;
}