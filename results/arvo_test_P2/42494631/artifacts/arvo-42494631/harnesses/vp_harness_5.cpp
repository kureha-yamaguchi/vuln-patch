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

// Route: drive the PLY header parser directly through the public
// PLYReader::readHeader entry point (instead of the generic read()),
// which runs PLYReader::parse -> ply_parser::parse ->
// parse_scalar_property_definition -> scalarPropertyDefinitionCallback
// -> amendProperty. Afterwards, on a build where that path no longer
// crashes, the same bytes are pushed through the full read() path with
// the origin/orientation overload, using a fresh reader each time so
// internal state (range_grid_) is owned and released per reader.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size > 0)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // 1) Header-only parse through readHeader (new route into amendProperty).
    int header_ok = -1;
    unsigned int header_fields = 0;
    {
        pcl::PLYReader header_reader;
        pcl::PCLPointCloud2 header_cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_ok = header_reader.readHeader(fname, header_cloud, origin, orientation,
                                             ply_version, data_type, data_idx, 0);
        if (header_ok == 0)
            header_fields = static_cast<unsigned int>(header_cloud.fields.size());
    }
    (void)header_fields;

    // 2) Repeat header parse with a non-zero offset (different option path).
    {
        pcl::PLYReader header_reader2;
        pcl::PCLPointCloud2 header_cloud2;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader2.readHeader(fname, header_cloud2, origin, orientation,
                                  ply_version, data_type, data_idx,
                                  static_cast<int>(size & 0x3));
    }

    // 3) Full read with origin/orientation overload on a fresh reader.
    {
        pcl::PLYReader full_reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        full_reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }

    unlink(filename);
    return 0;
}