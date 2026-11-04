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
// The original crash is reached through PLYReader::read -> readHeader -> parse
// -> ply_parser::parse -> parse_scalar_property -> vertexScalarPropertyCallback.
//
// All accepted harnesses hit it through PLYReader::read / loadPLYFile. Here we
// instead drive the SAME bytes through:
//   1) PLYReader::readHeader(...) directly — a distinct public entry point no
//      accepted harness calls, which performs the header parse (and the scalar
//      property callbacks that overflow cloud_->data) without the full read()
//      wrapper around it; AND
//   2) the PolygonMesh overload of PLYReader::read, a sibling public read path
//      that sets up different point-cloud/mesh state before the same parser
//      callbacks run.
//
// Both exercise the root cause (vertexScalarPropertyCallback writing at
// vertex_count_ * point_step + vertex_offset_before_ into a data buffer whose
// size the header's declared vertex count / property layout does not match)
// via call paths and entry points the existing set never walked.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_hdr.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1: readHeader directly — new public entry point into the region.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        reader.readHeader (fname, cloud, origin, orientation,
                           ply_version, data_type, data_idx, 0);
    }

    // Route 2: the PolygonMesh read overload — a sibling public read path that
    // configures mesh-specific parser state before the same scalar property
    // callbacks run against cloud_->data.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read (fname, mesh);
    }

    unlink(filename);
    return 0;
}