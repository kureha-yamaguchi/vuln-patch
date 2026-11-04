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

#include <Eigen/Core>
#include <Eigen/Geometry>

// H4: drive the same PLY bytes into pcl::PLYReader::parse, which is reached
// via the public readHeader() entry point (parse() itself is private).
// readHeader() sets up vertex_count_/offset state and installs the property
// callbacks that feed the overflowing memcpy. We reach it through a route no
// accepted harness takes (readHeader), in addition to the reference read()
// path, so that on the fixed build the fuzzer can explore the header-parse
// logic directly with a freely-mutated vertex count.

static void write_tmp(const char *name, const uint8_t *buf, size_t n) {
    FILE *fp = fopen(name, "wb");
    if (!fp) return;
    if (n) fwrite(buf, 1, n, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Anchor: keep the reference harness's byte-to-API mapping exactly --
    // write the raw fuzz bytes out as a PLY file and feed them to the reader.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h4.%d", (int)getpid());

    write_tmp(filename, data, size);

    // Route-in #1 (NEW): pcl::PLYReader::readHeader -- a public entry point
    // not exercised by the accepted harnesses. It internally calls the
    // private PLYReader::parse (the H4 target) on the same bytes, trusting the
    // declared 'element vertex N' count to size cloud_->data.
    try {
        pcl::PCLPointCloud2 header_cloud;
        pcl::PLYReader header_reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_reader.readHeader(filename, header_cloud, origin, orientation,
                                 ply_version, data_type, data_idx, 0);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    // Route-in #2 (anchor): the reference read() path -- this reproduces the
    // original byte-to-API mapping so the recorded PoC remains a valid seed
    // and drives the full parse (readHeader -> parse -> parse_scalar_property
    // -> vertexScalarPropertyCallback) that the crash lives in.
    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}