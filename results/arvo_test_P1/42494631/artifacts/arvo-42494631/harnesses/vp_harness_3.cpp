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
// (header-only parse, which builds cloud_->fields via the property definition
// callbacks and reaches amendProperty), then on a non-crashing build continue
// with the full-cloud read using origin/orientation, and the PolygonMesh read
// path, each with a fresh reader so per-reader state (range_grid_, cloud_)
// is not reused across calls.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // 1) Header-only path: readHeader -> parse -> property definition callbacks.
    int header_ok = -1;
    std::size_t header_fields = 0;
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_ok = reader.readHeader(fname, cloud, origin, orientation,
                                      ply_version, data_type, data_idx, 0);
        if (header_ok == 0)
            header_fields = cloud.fields.size();
    }

    // 2) Full read with origin/orientation overload (fresh reader).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int rc = reader.read(fname, cloud, origin, orientation, ply_version, 0);
        (void)rc;
        (void)header_fields;
    }

    // 3) PolygonMesh read path (fresh reader): exercises face/list handling
    //    on top of the same header parsing.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        int rc = reader.read(fname, mesh, 0);
        (void)rc;
    }

    unlink(filename);
    return 0;
}