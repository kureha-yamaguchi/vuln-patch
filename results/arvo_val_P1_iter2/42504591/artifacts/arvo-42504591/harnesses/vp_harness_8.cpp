#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// New route into the region:
//
// The accepted harnesses drive bytes into the vertexScalarPropertyCallback
// overflow via PLYReader::read / loadPLYFile. This harness instead enters the
// same crash region through the LOWER-LEVEL public entry points that
// read()/loadPLYFile() sit on top of:
//
//   pcl::PLYReader::readHeader(...)   [uncovered, crash-frame]
//   pcl::PLYReader::read(...)         full 8-arg overload with origin/orientation
//
// readHeader is the exact frame named in the crash stack (#11) and it is NOT
// called by any accepted harness (they all go through read(file,cloud) or
// loadPLYFile). Calling readHeader directly drives the same bytes through
// PLYReader::parse -> ply_parser::parse -> parse_scalar_property ->
// vertexScalarPropertyCallback, i.e. the same root cause (vertex_count_ *
// point_step + vertex_offset_before_ not bounded against the actual
// cloud_->data buffer), but along the header-parse path with the explicit
// origin/orientation/version arguments that the generic read() hides.
//
// The root cause: the header declares N vertices and a set of scalar
// properties, which sizes cloud.data, but the parser keeps writing scalar
// values via memcpy at an offset that is never re-checked against data.size().
// Any header whose declared geometry disagrees with the number of property
// values actually streamed violates the same assumption -- exactly what
// readHeader lets us exercise directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Anchor: same bytes-to-file mapping as the reference harness, so the
    // recorded PoC remains a valid seed.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route A: enter via the uncovered readHeader() public entry point.
    // This drives the same header/property parsing that reaches
    // vertexScalarPropertyCallback, but through a call no accepted harness
    // makes, with the explicit out-parameters it exposes.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        try {
            reader.readHeader(fname, cloud, origin, orientation,
                              ply_version, data_type, data_idx);
        } catch (...) {
            // swallow non-sanitizer exceptions; memory bugs still trap
        }
    }

    // Route B: enter via the full 8-argument read() overload (origin /
    // orientation / version), distinct from the 2-arg read()/loadPLYFile the
    // accepted harnesses use. This reparses the same bytes all the way through
    // the body, re-exercising parse_scalar_property for the body section.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;

        try {
            reader.read(fname, cloud, origin, orientation, ply_version);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}