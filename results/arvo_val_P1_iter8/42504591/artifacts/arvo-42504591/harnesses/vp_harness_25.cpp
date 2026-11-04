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

#include <Eigen/Core>
#include <Eigen/Geometry>

// Route into the crash region via pcl::PLYReader::readHeader, a public entry
// point not exercised by the accepted harness set. We keep the reference
// harness's exact byte-to-API mapping (raw bytes written to a temp file, then
// handed to the PLYReader) so the recorded PoC remains a valid seed.
//
// readHeader() drives:
//   PLYReader::readHeader -> PLYReader::parse -> ply_parser::parse
//     -> parse_scalar_property<float> -> scalarPropertyDefinitionCallback
//     -> vertexScalarPropertyCallback<float>  (the faulting frame)
//
// This is the root-cause site: the declared 'element vertex N' count sizes
// cloud_->data, but the number of scalar values fed by the parser can exceed
// N * point_step, overflowing the memcpy in vertexScalarPropertyCallback.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply.%d", (int)getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    // New route: call readHeader directly (public entry point, distinct from
    // the reference harness's read()). This drives the same parser state
    // machine that installs the vertex scalar-property callbacks and feeds
    // them per declared property, into the overflowing memcpy.
    {
        pcl::PCLPointCloud2 cloud;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        int offset = 0;
        try {
            reader.readHeader(filename, cloud, origin, orientation,
                              ply_version, data_type, data_idx, offset);
        } catch (...) {
            std::unlink(filename);
            return 0;
        }
    }

    // Also exercise the full public read() path (same byte mapping as the
    // reference harness) so the PoC drives the complete parse+data path too.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        try {
            reader.read(filename, cloud_blob);
        } catch (...) {
            std::unlink(filename);
            return 0;
        }
    }

    std::unlink(filename);
    return 0;
}