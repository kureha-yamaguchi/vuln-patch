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

    // Same bytes-to-API mapping as the reference harness: raw bytes to a file.
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);
    const std::string fname(filename);

    // Route 1: header-only parse (not called by any accepted harness).
    {
        pcl::PLYReader hreader;
        pcl::PCLPointCloud2 hcloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        hreader.readHeader(fname, hcloud, origin, orientation,
                           ply_version, data_type, data_idx, 0);
    }

    // Route 2: polygon-mesh read path (separate body that parses the same
    // element/property layout and resizes cloud data).
    {
        pcl::PLYReader mreader;
        pcl::PolygonMesh mesh;
        if (mreader.read(fname, mesh) == 0) {
            const pcl::PCLPointCloud2 &c = mesh.cloud;
            if (c.width && c.height &&
                c.row_step == c.point_step * c.width &&
                c.data.size() < static_cast<size_t>(c.row_step) * c.height) {
                fprintf(stderr,
                        "[oracle:ply-mesh-data-size] data.size()=%zu < row_step*height=%zu\n",
                        c.data.size(),
                        static_cast<size_t>(c.row_step) * c.height);
                unlink(filename);
                std::abort();
            }
        }
    }

    // Route 3: the anchored PCLPointCloud2 read (the known crash frame).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        if (reader.read(fname, cloud_blob) == 0) {
            if (cloud_blob.width && cloud_blob.height &&
                cloud_blob.row_step == cloud_blob.point_step * cloud_blob.width &&
                cloud_blob.data.size() <
                    static_cast<size_t>(cloud_blob.row_step) * cloud_blob.height) {
                fprintf(stderr,
                        "[oracle:ply-cloud-data-size] data.size()=%zu < row_step*height=%zu\n",
                        cloud_blob.data.size(),
                        static_cast<size_t>(cloud_blob.row_step) * cloud_blob.height);
                unlink(filename);
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}