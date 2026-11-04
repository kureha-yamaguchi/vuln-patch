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

// Write the raw fuzz bytes to a file, exactly like the reference harness,
// so the recorded PoC remains a valid seed. Then drive the same PLY header
// parsing (which installs the scalar/list property definition callbacks that
// end in PLYReader::amendProperty) through several public entry points.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // 1) Anchor: same call as the reference harness.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob);
    }

    // 2) Header-only parse: parse() -> property definition callbacks ->
    //    amendProperty, without the data-reading stage.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(fname, cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // 3) Full read with origin/orientation outputs.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }

    // 4) Mesh read: face/list callbacks in addition to the vertex properties.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        reader.read(fname, mesh, 0);
    }

    // 5) Repeated use of a single reader (state carried across parses).
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 c1, c2;
        reader.read(fname, c1);
        reader.read(fname, c2);
    }

    // 6) Typed point cloud read via the template path.
    {
        pcl::PointCloud<pcl::PointXYZ> pc;
        pcl::PLYReader reader;
        reader.read(fname, pc);
    }

    // 7) Convenience loaders.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::io::loadPLYFile(fname, cloud);
    }
    {
        pcl::PolygonMesh mesh;
        pcl::io::loadPLYFile(fname, mesh);
    }

    unlink(filename);
    return 0;
}