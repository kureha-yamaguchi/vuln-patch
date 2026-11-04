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

// Route: drive the raw PLY bytes first through PLYReader::readHeader (a public
// entry point no accepted harness calls; the header pass already runs the full
// ply_parser and hence the vertex scalar callbacks into cloud_->data), then
// through the PolygonMesh read overload (different callback set: faces/range
// grid), and finally the full PCLPointCloud2 read with origin/orientation.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // 1) Header-only route (new public entry point).
    {
        pcl::PCLPointCloud2 hdr_cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int rc = reader.readHeader(fname, hdr_cloud, origin, orientation,
                                   ply_version, data_type, data_idx, 0);
        if (rc == 0) {
            // Oracle: header parsing succeeded, so row_step must reflect
            // point_step * width (readHeader computes it that way).
            if (hdr_cloud.row_step != hdr_cloud.point_step * hdr_cloud.width) {
                fprintf(stderr, "[oracle:ply-rowstep] row_step %u != point_step %u * width %u\n",
                        hdr_cloud.row_step, hdr_cloud.point_step, hdr_cloud.width);
                unlink(filename);
                std::abort();
            }
        }
    }

    // 2) PolygonMesh route (vertex + face callbacks).
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        reader.read(fname, mesh, 0);
    }

    // 3) Full PCLPointCloud2 read with origin/orientation/version outputs.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int rc = reader.read(fname, cloud, origin, orientation, ply_version, 0);
        if (rc == 0) {
            size_t need = static_cast<size_t>(cloud.point_step) *
                          static_cast<size_t>(cloud.width) *
                          static_cast<size_t>(cloud.height);
            if (cloud.data.size() < need) {
                fprintf(stderr, "[oracle:ply-datasize] data.size %zu < point_step*width*height %zu\n",
                        cloud.data.size(), need);
                unlink(filename);
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}