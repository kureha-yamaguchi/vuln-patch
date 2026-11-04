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

// Root cause under study: PLYReader::vertexScalarPropertyCallback writes into
// cloud_->data at vertex_count_ * point_step + vertex_offset_before_ without
// checking that the computed offset lies inside the buffer sized from the
// header. Any header/body mismatch (odd property names, duplicate/unknown
// properties, more scalar values than declared, garbage between headers)
// can push the write past the allocation. We drive the same file through
// every public PLYReader entry point that ends up in the parser callbacks.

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

    // 1) Anchor: same call as the reference harness.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob);
    }

    // 2) readHeader directly (the frame that performs the parse and the
    //    vertex callbacks in the crash stack).
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0, data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(fname, cloud, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // 3) Full read with origin/orientation overload.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        reader.read(fname, cloud, origin, orientation, ply_version, 0);
    }

    // 4) Mesh read: also exercises face callbacks alongside vertex callbacks.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        reader.read(fname, mesh);
    }

    // 5) Typed point cloud read (goes through PCLPointCloud2 + fromPCLPointCloud2).
    {
        pcl::PointCloud<pcl::PointXYZ> pc;
        pcl::PLYReader reader;
        reader.read(fname, pc);
    }

    // 6) Re-entrant use of one reader: state (vertex_count_, offsets,
    //    cloud_ pointer) carried across two parses of the same file.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 c1, c2;
        reader.read(fname, c1);
        reader.read(fname, c2);
    }

    // 7) Convenience free function.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::io::loadPLYFile(fname, cloud);
    }

    unlink(filename);
    return 0;
}