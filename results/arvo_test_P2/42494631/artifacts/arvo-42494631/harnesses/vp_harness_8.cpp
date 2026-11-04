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
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: header-only parse through the public readHeader entry point.
    // This drives PLYReader::parse -> ply_parser::parse ->
    // parse_scalar_property_definition -> amendProperty without going
    // through PLYReader::read.
    int hdr_ret = -1;
    unsigned int hdr_data_idx = 0;
    {
        pcl::PLYReader hdr_reader;
        pcl::PCLPointCloud2 hdr_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        hdr_ret = hdr_reader.readHeader(fname, hdr_cloud, origin, orientation,
                                        ply_version, data_type, hdr_data_idx, 0);
        (void)hdr_ret;
    }

    // Route 2: full read through the origin/orientation overload, using a
    // fresh reader so per-reader state (range_grid_) is not reused.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int ret = reader.read(fname, cloud, origin, orientation, ply_version, 0);

        // Route 3: re-entrant use — copy the reader and read again into a
        // separate cloud; results should agree with the first read.
        if (ret >= 0) {
            pcl::PLYReader reader2(reader);
            pcl::PCLPointCloud2 cloud2;
            Eigen::Vector4f origin2;
            Eigen::Quaternionf orientation2;
            int ply_version2 = 0;
            int ret2 = reader2.read(fname, cloud2, origin2, orientation2,
                                    ply_version2, 0);
            if (ret2 >= 0) {
                if (cloud.fields.size() != cloud2.fields.size() ||
                    cloud.width != cloud2.width ||
                    cloud.height != cloud2.height ||
                    cloud.data.size() != cloud2.data.size()) {
                    fprintf(stderr,
                            "[oracle:ply-reread] repeated read of same file "
                            "produced different cloud layout\n");
                    unlink(filename);
                    std::abort();
                }
            }
        }
    }

    unlink(filename);
    return 0;
}