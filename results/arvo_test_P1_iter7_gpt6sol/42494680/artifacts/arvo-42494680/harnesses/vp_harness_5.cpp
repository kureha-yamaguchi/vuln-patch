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
    if (size < 5)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise the binary PCD body reader before replaying the original bytes
    // through the reference harness's PLY path.
    const unsigned width = data[0];
    const unsigned height = 1u + (data[1] & 3u);
    const unsigned field_size = 1u << (data[2] & 3u);
    const unsigned field_count = data[3];
    const char field_type = field_size == 8 ? 'F' : 'U';

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    std::fprintf(fp,
                 "# .PCD v0.7 - Point Cloud Data file format\n"
                 "VERSION 0.7\n"
                 "FIELDS x\n"
                 "SIZE %u\n"
                 "TYPE %c\n"
                 "COUNT %u\n"
                 "WIDTH %u\n"
                 "HEIGHT %u\n"
                 "VIEWPOINT 0 0 0 1 0 0 0\n"
                 "POINTS %u\n"
                 "DATA binary\n",
                 field_size, field_type, field_count,
                 width, height, width * height);
    std::fwrite(data + 5, 1, size - 5, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 pcd_cloud;
    pcl::PCDReader pcd_reader;
    pcd_reader.read(filename, pcd_cloud);

    // Preserve the recorded PoC's exact bytes-to-file mapping for the PLY
    // reader; no prefix or transformation is applied to this input.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 ply_cloud;
    pcl::PLYReader ply_reader;
    ply_reader.read(filename, ply_cloud);
    unlink(filename);
    return 0;
}