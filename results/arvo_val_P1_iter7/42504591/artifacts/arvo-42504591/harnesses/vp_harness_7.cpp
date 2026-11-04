#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <string>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H5: drive the list-property / multi-element (vertex + face) path.
//
// Root cause: vertexScalarPropertyCallback (and the parallel list/element
// callbacks) assume cloud_->data is big enough for point_step*width bytes,
// but the number of values actually parsed from the body is driven by the
// data stream, not re-validated against the header-sized allocation.
//
// This harness builds a PLY container with TWO elements (vertex + face) and
// a 'property list uchar int vertex_indices' so the list-property parse path
// is exercised.  The fuzzer owns the declared counts N, M and the list
// lengths / body tokens, so it can declare more or fewer values than the
// allocation expects.
//
// Route: we construct the PLY in-memory, write it to a temp file, and call
// the public pcl::PLYReader::read() entry point (same bytes->API mapping as
// the reference harness).  We splice the fuzz bytes into the count fields
// and the body so libFuzzer starts inside the right dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few control bytes.
    if (size < 4)
        return 0;

    // Carve controlling fields from the fuzz input; give libFuzzer the whole
    // range (no clamping to "safe" values).
    unsigned int vertex_count = data[0] | (static_cast<unsigned int>(data[1]) << 8);
    unsigned int face_count   = data[2] | (static_cast<unsigned int>(data[3]) << 8);

    const uint8_t *body = data + 4;
    size_t body_size = size - 4;

    // Build the PLY header declaring vertex + face elements with a list
    // property so the list-property parse path is driven.
    std::string ply;
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex " + std::to_string(vertex_count) + "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "element face " + std::to_string(face_count) + "\n";
    ply += "property list uchar int vertex_indices\n";
    ply += "end_header\n";

    // Append the fuzz-controlled body verbatim; the body supplies the actual
    // token/list-count values that may violate the declared counts.
    ply.append(reinterpret_cast<const char *>(body), body_size);

    // Write to a temp file and read via the public reader entry point.
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_h5.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // Exercise readHeader explicitly first (a distinct public entry point
    // that walks the same parse() / list-property chain), then the full
    // read() path.  Both drive the new multi-element / list route before any
    // anchored crash site.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0, data_type = 0;
        unsigned int data_idx = 0;
        reader.readHeader(filename, cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}