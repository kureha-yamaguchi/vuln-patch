#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 9)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // Exercise the ASCII range-grid path through the full public read overload
    // before replaying the unmodified input through the reference entry point.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    const unsigned vertex_count = 1u + (data[1] & 3u);
    const uint32_t fuzzed_index =
        uint32_t(data[2]) |
        (uint32_t(data[3]) << 8) |
        (uint32_t(data[4]) << 16) |
        (uint32_t(data[5]) << 24);
    const uint32_t index = (data[0] & 1u) ? fuzzed_index : 0u;
    const bool extra_field = (data[1] & 4u) != 0;

    std::fprintf(fp,
                 "ply\n"
                 "format ascii 1.0\n"
                 "obj_info num_cols 1\n"
                 "obj_info num_rows 1\n"
                 "element vertex %u\n"
                 "property float x\n"
                 "property float y\n"
                 "property float z\n",
                 vertex_count);
    if (extra_field)
        std::fputs("property double intensity\n", fp);
    std::fputs("element range_grid 1\n"
               "property list uchar int vertex_indices\n"
               "end_header\n", fp);

    for (unsigned i = 0; i < vertex_count; ++i) {
        std::fprintf(fp, "%u %u %u",
                     unsigned(data[6]), unsigned(data[7]), unsigned(data[8]));
        if (extra_field)
            std::fprintf(fp, " %u", unsigned(data[6 + (i % 3)]));
        std::fputc('\n', fp);
    }
    std::fprintf(fp, "1 %u\n", static_cast<unsigned>(index));
    std::fclose(fp);

    pcl::PCLPointCloud2 grid_cloud;
    pcl::PLYReader grid_reader;
    Eigen::Matrix<float, 4, 1, 0, 4, 1> origin;
    Eigen::Quaternion<float, 0> orientation;
    int version = 0;
    grid_reader.read(filename, grid_cloud, origin, orientation, version, 0);

    // Preserve the reference harness's raw bytes-to-file mapping for the PoC.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);
    unlink(filename);
    return 0;
}