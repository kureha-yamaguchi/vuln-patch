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
    if (size < 6)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d",
                  static_cast<int>(getpid()));

    // Exercise an ASCII range-grid reference through the explicit read
    // overload before replaying the input through the reference route.
    const unsigned vertex_count = 1u + (data[4] & 3u);
    const uint32_t reference =
        uint32_t(data[0]) |
        (uint32_t(data[1]) << 8) |
        (uint32_t(data[2]) << 16) |
        (uint32_t(data[3]) << 24);

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    std::fprintf(fp,
                 "ply\n"
                 "format ascii 1.0\n"
                 "obj_info num_cols 1\n"
                 "obj_info num_rows 1\n"
                 "element vertex %u\n"
                 "property float x\n"
                 "property float y\n"
                 "property float z\n"
                 "element range_grid 1\n"
                 "property list uchar int vertex_indices\n"
                 "end_header\n",
                 vertex_count);
    for (unsigned i = 0; i < vertex_count; ++i)
        std::fprintf(fp, "0 0 0\n");
    std::fprintf(fp, "1 %u\n", static_cast<unsigned>(reference));
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Matrix<float, 4, 1, 0, 4, 1> origin =
            Eigen::Matrix<float, 4, 1, 0, 4, 1>::Zero();
        Eigen::Quaternion<float, 0> orientation =
            Eigen::Quaternion<float, 0>::Identity();
        int version = 0;
        reader.read(filename, cloud, origin, orientation, version, 0);
    }

    // Preserve the reference harness's unmodified bytes-to-file mapping.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        reader.read(filename, cloud);
    }

    unlink(filename);
    return 0;
}