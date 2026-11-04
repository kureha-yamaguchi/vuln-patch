#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// Sibling-bug harness for the heap-buffer-overflow in
//   pcl::PLYReader::vertexScalarPropertyCallback<float>
//
// Root cause: vertexScalarPropertyCallback writes
//   cloud_->data[vertex_count_ * point_step + vertex_offset_before_]
// without any bounds check. cloud_->data is sized from the declared
// "element vertex N" count and the properties seen in the header.
// When the header lies — e.g. a vertex count that does not match the
// amount of allocated buffer, extra/odd properties, or property parsing
// that de-syncs vertex_offset_before_ / vertex_count_ from the buffer —
// the memcpy writes out of bounds.
//
// The PoC is a PLY header/body. We keep the reference harness's exact
// bytes->file->reader.read mapping so the recorded PoC remains a valid
// seed. We then EXPLORE: drive the same parsed bytes through additional
// public PLYReader entry points (readHeader directly, read into a typed
// cloud, re-entrant reuse of the same reader object) so mutations reach
// vertexScalarPropertyCallback along paths the generic reference target
// never exercises.

static void write_tmp(const char *filename, const uint8_t *data, size_t size)
{
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep file size bounded to avoid pathological slowness, but preserve
    // the PoC's structure verbatim.
    if (size == 0)
        return 0;

    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.ply.%d", getpid());

    write_tmp(filename, data, size);

    // --- Path 1: direct readHeader() -------------------------------------
    // readHeader is the frame that allocated/parses the vertex buffer and
    // directly drives parse() -> parse_scalar_property -> the callback.
    // Calling it in isolation exercises the header-sizing assumption that
    // the crash depends on.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        try {
            reader.readHeader(filename, cloud, origin, orientation,
                              ply_version, data_type, data_idx, 0);
        } catch (...) {
        }
    }

    // --- Path 2: full read() into PCLPointCloud2 (reference mapping) ------
    // This is the same call the original fuzz target makes; it reaches the
    // same callback through read()->readHeader()->parse().
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        try {
            reader.read(filename, cloud_blob);
        } catch (...) {
        }
    }

    // --- Path 3: read() into a typed point cloud -------------------------
    // Different template instantiation / conversion path over the same
    // parsed data; the scalar property callbacks still fire during header
    // body parsing.
    {
        pcl::PLYReader reader;
        pcl::PointCloud<pcl::PointXYZ> cloud_xyz;
        try {
            reader.read(filename, cloud_xyz);
        } catch (...) {
        }
    }

    // --- Path 4: re-entrant reuse of a single reader ---------------------
    // Re-reading with the same reader object exercises state that is reset
    // (or not) between parses: vertex_count_, vertex_offset_before_,
    // range_grid_, cloud_. Stale state is a classic sibling of the
    // out-of-bounds write.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 a, b;
        try {
            reader.read(filename, a);
            reader.read(filename, b);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}