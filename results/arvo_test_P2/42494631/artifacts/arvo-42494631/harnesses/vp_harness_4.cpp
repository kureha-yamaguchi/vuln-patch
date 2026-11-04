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
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: header-only parse through the public readHeader entry point.
    // This drives PLYReader::parse -> ply_parser::parse ->
    // scalar/list property definition callbacks -> amendProperty
    // without going through read().
    int hdr_ok = -1;
    pcl::PCLPointCloud2 hdr_cloud;
    try {
        pcl::PLYReader hdr_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        hdr_ok = hdr_reader.readHeader(fname, hdr_cloud, origin, orientation,
                                       ply_version, data_type, data_idx, 0);
    } catch (...) {
        hdr_ok = -1;
    }

    // Route 2: full read with origin/orientation overload on a fresh reader
    // (separate object so range_grid_ allocated by readHeader is not leaked).
    try {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int res = reader.read(fname, cloud, origin, orientation, ply_version, 0);

        if (res == 0) {
            // Oracle: a successful full read must agree with a successful
            // header read on the field layout.
            if (hdr_ok == 0 && hdr_cloud.fields.size() != cloud.fields.size()) {
                fprintf(stderr,
                        "[oracle:ply-header-fields] readHeader gave %zu fields, read gave %zu\n",
                        hdr_cloud.fields.size(), cloud.fields.size());
                std::abort();
            }

            // Drive the parsed cloud through conversions when it is self-consistent.
            std::size_t expected =
                static_cast<std::size_t>(cloud.width) * cloud.height * cloud.point_step;
            bool fields_ok = true;
            for (const auto &f : cloud.fields) {
                if (f.offset > cloud.point_step) { fields_ok = false; break; }
            }
            if (fields_ok && cloud.point_step > 0 && cloud.data.size() == expected &&
                cloud.row_step == cloud.point_step * cloud.width) {
                pcl::PointCloud<pcl::PointXYZ> xyz;
                pcl::fromPCLPointCloud2(cloud, xyz);
            }
        }
    } catch (...) {
    }

    unlink(filename);
    return 0;
}