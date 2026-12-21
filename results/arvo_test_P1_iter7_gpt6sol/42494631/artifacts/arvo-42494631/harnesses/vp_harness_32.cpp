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
    if (size < 6 || size > 65536)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    // First exercise the header-only entry point with a valid binary PLY
    // container. Fuzz bytes control which color fields precede the others.
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;

    std::fputs("ply\nformat binary_little_endian 1.0\n"
               "element vertex 1\n"
               "property float x\nproperty float y\nproperty float z\n", fp);

    static const char *const names[] = {"alpha", "red", "green", "blue"};
    static const char *const aliases[] = {"a", "r", "g", "b"};
    const unsigned first = data[0] & 3;
    const unsigned step = (data[1] & 1) ? 1 : 3;
    const unsigned count = 1 + (data[2] & 3);
    for (unsigned i = 0; i < count; ++i) {
        const unsigned field = (first + i * step) & 3;
        const char *name = (data[3 + i] & 16) ? aliases[field] : names[field];
        std::fprintf(fp, "property uchar %s\n", name);
    }
    std::fputs("end_header\n", fp);
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int version = 0;
        int data_type = 0;
        unsigned int data_index = 0;
        reader.readHeader(filename, cloud, origin, orientation,
                          version, data_type, data_index, 0);
    }

    // Preserve the reference harness's exact raw-file mapping for the PoC.
    fp = std::fopen(filename, "wb");
    if (!fp) {
        unlink(filename);
        return 0;
    }
    std::fwrite(data, size, 1, fp);
    std::fclose(fp);

    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    reader.read(filename, cloud);
    unlink(filename);
    return 0;
}