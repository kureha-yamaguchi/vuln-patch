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

// H5: drive the PLY parser through a multi-element layout that contains
// a 'property list uchar int vertex_indices' on a face element, plus a
// vertex element with scalar float properties. The list-property path and
// the per-element callbacks compute write offsets from the DATA STREAM's
// supplied counts, trusting the header-declared element counts to bound
// them. By carving the declared vertex/face counts from the fuzz bytes and
// handing the body to the fuzzer, we interrogate whether the list/multi-
// element route re-validates writes against the allocation.
//
// Route distinction: this harness uses pcl::io::loadPolygonFilePLY / the
// PolygonMesh read entry, which walks faces + list properties, rather than
// the flat PCLPointCloud2 PLYReader::read that earlier harnesses used.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve the controlling header fields explicitly; give the fuzzer the
    // whole numeric range for the declared element counts (do NOT clamp).
    uint32_t vcount =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8);   // declared vertex count
    uint32_t fcount =
        (uint32_t)data[2] | ((uint32_t)data[3] << 8);   // declared face count

    const uint8_t *body = data + 4;
    size_t body_len = size - 4;

    // Build a PLY container that forces the multi-element + list-property
    // dialect, then splice the raw fuzz bytes into the data body so the
    // list-counts and scalar tokens come straight from the fuzzer.
    std::string ply;
    ply.reserve(body_len + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += std::to_string(vcount);
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";
    ply += "element face ";
    ply += std::to_string(fcount);
    ply += "\n";
    ply += "property list uchar int vertex_indices\n";
    ply += "end_header\n";

    // Append the fuzzer-owned body verbatim (scalar tokens + list counts).
    ply.append(reinterpret_cast<const char *>(body), body_len);

    // Write to a temp file (PLYReader API is filename-based).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h5_fuzz.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    // Primary route: load as a PolygonMesh, exercising the face/list-property
    // parse path (vertexListPropertyCallback + per-element callbacks) that the
    // flat PCLPointCloud2 reader harnesses do not drive.
    {
        pcl::PolygonMesh mesh;
        pcl::io::loadPolygonFilePLY(filename, mesh);
    }

    // Secondary route in the same region: the generic PLYReader::read over the
    // same multi-element body, so the fuzzer can also reach the scalar vertex
    // callbacks through the list-bearing header variant.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}