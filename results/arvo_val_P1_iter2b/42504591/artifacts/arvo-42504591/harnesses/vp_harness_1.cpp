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

// Root cause under test: PLYReader's vertex scalar callbacks write into
// cloud_->data at vertex_count_ * point_step + vertex_offset_before_ without
// checking that this offset (plus sizeof(Scalar)) stays inside the buffer that
// was sized from the header. The header-declared layout and the stream contents
// can disagree, so the write runs past the end.
//
// Most direct route: write the fuzz bytes verbatim to a file, exactly as the
// reference harness does, so the recorded PoC stays a valid seed. Then drive
// the same file through the other public PLYReader entry points that reach
// the same parser and callbacks: the explicit-origin read overload,
// readHeader, the PolygonMesh read, and the templated PointCloud read.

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

    // 1) Same anchor as the reference harness: generic PCLPointCloud2 read.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob);
    }

    // 2) Explicit origin/orientation overload of read.
    {
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob, origin, orientation, file_version, 0);
    }

    // 3) readHeader alone. The header parse drives the whole ply_parser,
    //    including the vertex scalar callbacks.
    {
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0, data_type = 0;
        unsigned int data_idx = 0;
        pcl::PLYReader reader;
        reader.readHeader(fname, cloud_blob, origin, orientation,
                          file_version, data_type, data_idx, 0);
    }

    // 4) PolygonMesh read. Face/element handling coexists with the vertex
    //    callbacks on this path.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        reader.read(fname, mesh, 0);
    }

    // 5) Templated typed read, which also performs a conversion afterwards.
    {
        pcl::PointCloud<pcl::PointXYZ> cloud;
        pcl::PLYReader reader;
        reader.read(fname, cloud, 0);
    }

    // 6) Re-entrant use: reuse one reader for consecutive reads, so state
    //    carried over between parses (vertex counters, offsets) is exercised.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 a, b;
        reader.read(fname, a);
        reader.read(fname, b);
    }

    unlink(filename);
    return 0;
}