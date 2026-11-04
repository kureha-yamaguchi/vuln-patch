#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // 1) Most direct route into the header parser (and thus amendProperty):
    //    readHeader only parses the header via PLYReader::parse.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(fname, cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // 2) Full read into PCLPointCloud2 with explicit origin/orientation.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }

    // 3) Read into a PolygonMesh (different callback set: face lists etc.).
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(fname, mesh, 0);
    }

    // 4) Re-entrant use of the same reader object on PCLPointCloud2.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_a;
        pcl::PCLPointCloud2 cloud_b;
        reader.read(fname, cloud_a);
        reader.read(fname, cloud_b);
    }

    unlink(filename);
    return 0;
}