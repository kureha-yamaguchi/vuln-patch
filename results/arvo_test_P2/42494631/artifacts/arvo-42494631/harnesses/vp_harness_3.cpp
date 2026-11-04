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
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: header-only parse through the public readHeader entry point.
    // This drives PLYReader::parse -> ply_parser::parse ->
    // parse_scalar_property_definition -> amendProperty without going
    // through the full read() path.
    int hdr_ok = -1;
    pcl::PCLPointCloud2 hdr_cloud;
    {
        pcl::PLYReader hdr_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        hdr_ok = hdr_reader.readHeader(fname, hdr_cloud, origin, orientation,
                                       ply_version, data_type, data_idx, 0);
    }

    // Route 2: full read with origin/orientation overload on a fresh reader
    // (fresh instance avoids leaking the range grid allocated by readHeader).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int res = reader.read(fname, cloud, origin, orientation, ply_version, 0);

        // Consistency: if both header parse and full read succeeded, the
        // field layout discovered by the header must match the full read.
        if (hdr_ok == 0 && res == 0) {
            if (hdr_cloud.fields.size() != cloud.fields.size()) {
                fprintf(stderr,
                        "[oracle:ply-header-fields] header fields %zu vs read fields %zu\n",
                        hdr_cloud.fields.size(), cloud.fields.size());
                unlink(filename);
                std::abort();
            }
            for (size_t i = 0; i < cloud.fields.size(); ++i) {
                if (hdr_cloud.fields[i].name != cloud.fields[i].name ||
                    hdr_cloud.fields[i].datatype != cloud.fields[i].datatype) {
                    fprintf(stderr,
                            "[oracle:ply-header-field-mismatch] field %zu differs\n", i);
                    unlink(filename);
                    std::abort();
                }
            }
        }
    }

    unlink(filename);
    return 0;
}