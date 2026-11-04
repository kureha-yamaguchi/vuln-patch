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

    // Route 1: drive the header parser directly through the public readHeader
    // entry point (no prior read()), which runs the full ply_parser over the
    // file including vertex scalar callbacks into the cloud buffer.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 hdr_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int hr = reader.readHeader(fname, hdr_cloud, origin, orientation,
                                   ply_version, data_type, data_idx, 0);
        if (hr == 0) {
            // Header claims a layout; the buffer the callbacks write into must
            // at least cover point_step for each declared vertex.
            (void)hdr_cloud.point_step;
        }
    }

    // Route 2: full read via the origin/orientation overload.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int r = reader.read(fname, cloud, origin, orientation, ply_version, 0);
        if (r == 0) {
            size_t need = static_cast<size_t>(cloud.point_step) *
                          static_cast<size_t>(cloud.width) *
                          static_cast<size_t>(cloud.height);
            if (cloud.data.size() < need) {
                fprintf(stderr,
                        "[oracle:ply-data-size] data.size()=%zu < point_step*width*height=%zu\n",
                        cloud.data.size(), need);
                std::abort();
            }
        }
    }

    // Route 3: polygon mesh reading path (vertex + face callbacks).
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(fname, mesh, 0);
    }

    // Route 4: free-function loader.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::io::loadPLYFile(fname, cloud);
    }

    unlink(filename);
    return 0;
}