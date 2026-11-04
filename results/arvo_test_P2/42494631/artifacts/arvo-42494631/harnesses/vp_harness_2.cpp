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
    if (size > 0)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: header-only parse via the public FileReader::readHeader entry
    // point (drives PLYReader::parse -> ply_parser -> property definition
    // callbacks -> amendProperty without going through read()).
    int hdr1_ret;
    std::size_t hdr1_fields = 0;
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        hdr1_ret = reader.readHeader(fname, cloud, origin, orientation,
                                     ply_version, data_type, data_idx, 0);
        hdr1_fields = cloud.fields.size();
    }

    // Determinism oracle: an independent reader parsing the same header
    // must produce the same result.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int hdr2_ret = reader.readHeader(fname, cloud, origin, orientation,
                                         ply_version, data_type, data_idx, 0);
        if (hdr2_ret != hdr1_ret ||
            (hdr2_ret == 0 && cloud.fields.size() != hdr1_fields)) {
            fprintf(stderr,
                    "[oracle:ply-header-determinism] ret %d/%d fields %zu/%zu\n",
                    hdr1_ret, hdr2_ret, hdr1_fields, cloud.fields.size());
            unlink(filename);
            std::abort();
        }
    }

    // Route 2: the free-function convenience loader (full read path).
    {
        pcl::PCLPointCloud2 cloud;
        pcl::io::loadPLYFile(fname, cloud);
    }

    unlink(filename);
    return 0;
}