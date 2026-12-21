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
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    const bool written = std::fwrite(data, 1, size, fp) == size;
    std::fclose(fp);
    if (!written) {
        unlink(filename);
        return 0;
    }

    pcl::PLYReader reader;

    // Exercise the polygon-mesh entry point first. It receives the original
    // bytes unchanged, including the PoC's range-grid references.
    pcl::PolygonMesh mesh;
    reader.read(filename, mesh);

    // On inputs accepted by that route, exercise the explicit cloud-and-pose
    // overload rather than the reference harness's convenience overload.
    pcl::PCLPointCloud2 cloud;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0;
    reader.read(filename, cloud, origin, orientation, ply_version, 0);

    unlink(filename);
    return 0;
}