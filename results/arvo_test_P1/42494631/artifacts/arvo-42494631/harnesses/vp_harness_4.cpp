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

// Route: drive the PLY bytes through PLYReader::readHeader directly (a public
// entry point no accepted harness calls) so the crash stack passes through
// readHeader -> PLYReader::parse -> ply_parser::parse ->
// parse_scalar_property_definition -> amendProperty.
// On a fixed build the harness continues into the PolygonMesh read path and
// the full PCLPointCloud2 read with origin/orientation, exercising the same
// property-definition callbacks under different reader states.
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

    // 1) Header-only parse (new public entry point).
    int header_ok = -1;
    unsigned int header_fields = 0;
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
            header_fields = static_cast<unsigned int>(cloud.fields.size());
    }

    // 2) Mesh read path: same property-definition callbacks, plus the
    //    face/list-property handling into the PolygonMesh.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(fname, mesh, 0);
    }

    // 3) Full cloud read with origin/orientation overload.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int rc = reader.read(fname, cloud, origin, orientation, ply_version, 0);
        // Oracle: a successful full read parses the same header, so it must
        // not have fewer fields than the header-only parse reported.
        if (rc == 0 && header_ok == 0 &&
            cloud.fields.size() != header_fields) {
            fprintf(stderr,
                    "[oracle:ply-header-fields] readHeader reported %u fields, "
                    "read produced %zu\n",
                    header_fields, cloud.fields.size());
            std::abort();
        }
    }

    unlink(filename);
    return 0;
}