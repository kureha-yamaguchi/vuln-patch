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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4 || size > (1u << 20))
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename),
                  "/tmp/libfuzzer.ply.%d", static_cast<int>(getpid()));

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, 1, size, fp) == size;
    std::fclose(fp);
    if (!written) {
        unlink(filename);
        return 0;
    }

    // Exercise the polygon-mesh entry point on the unmodified input before
    // invoking the point-cloud entry point used by the reference harness.
    pcl::PolygonMesh mesh;
    pcl::io::loadPLYFile(std::string(filename), mesh);

    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    reader.read(std::string(filename), cloud, origin, orientation,
                ply_version, 0);

    unlink(filename);
    return 0;
}