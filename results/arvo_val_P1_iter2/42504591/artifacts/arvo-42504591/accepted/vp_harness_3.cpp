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
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.ply.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: drive the header/data parser directly through the public
    // readHeader entry point (it runs the full ply_parser, including the
    // per-vertex scalar callbacks that write into cloud_->data).
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 hdr_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader.readHeader(fname, hdr_cloud, origin, orientation,
                                 ply_version, data_type, data_idx, 0);
    }

    // Route 2: full read through the free-function loader into a PCLPointCloud2
    // with origin/orientation, then convert to a typed cloud.
    {
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int res = pcl::io::loadPLYFile(fname, cloud, origin, orientation);
        if (res >= 0) {
            // Oracle: a successfully loaded cloud must hold at least
            // width*height points of point_step bytes each; otherwise any
            // consumer (e.g. fromPCLPointCloud2) reads out of bounds.
            uint64_t need = static_cast<uint64_t>(cloud.point_step) *
                            static_cast<uint64_t>(cloud.width) *
                            static_cast<uint64_t>(cloud.height);
            if (need > static_cast<uint64_t>(cloud.data.size())) {
                fprintf(stderr,
                        "[oracle:ply-data-size] point_step=%u width=%u height=%u "
                        "but data.size()=%zu\n",
                        cloud.point_step, cloud.width, cloud.height,
                        cloud.data.size());
                unlink(filename);
                std::abort();
            }
            pcl::PointCloud<pcl::PointXYZ> xyz;
            pcl::fromPCLPointCloud2(cloud, xyz);
        }
    }

    // Route 3: mesh loader (vertex + face callbacks).
    {
        pcl::PolygonMesh mesh;
        pcl::io::loadPLYFile(fname, mesh);
    }

    unlink(filename);
    return 0;
}