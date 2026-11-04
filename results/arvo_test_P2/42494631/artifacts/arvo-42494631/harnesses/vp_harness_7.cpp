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

// Route: drive the fuzzed PLY bytes through PLYReader::readHeader directly
// (the header-only entry point of the FileReader interface) before the
// full read. readHeader -> PLYReader::parse -> ply_parser::parse ->
// parse_scalar_property_definition -> scalarPropertyDefinitionCallback ->
// amendProperty, without the data-reading stage of read().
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

    // 1) Header-only route through the public readHeader entry point.
    int header_ok = -1;
    pcl::PCLPointCloud2 header_cloud;
    {
        pcl::PLYReader header_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_ok = header_reader.readHeader(fname, header_cloud, origin, orientation,
                                             ply_version, data_type, data_idx, 0);
        if (header_ok == 0) {
            // Re-entrant use of the same reader on the same file.
            pcl::PCLPointCloud2 header_cloud2;
            Eigen::Vector4f origin2;
            Eigen::Quaternionf orientation2;
            int v2 = 0, dt2 = 0;
            unsigned int di2 = 0;
            header_reader.readHeader(fname, header_cloud2, origin2, orientation2,
                                     v2, dt2, di2, 0);
        }
    }

    // 2) Full read via the origin/orientation overload with a fresh reader.
    if (header_ok == 0) {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }

    unlink(filename);
    return 0;
}