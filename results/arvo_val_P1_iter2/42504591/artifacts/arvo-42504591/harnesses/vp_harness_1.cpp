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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes->file mapping intact so the recorded
    // PoC remains a valid seed: write (data, size) verbatim to a temp file and
    // feed that filename to the real PLYReader public API.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_ply.%d", static_cast<int>(getpid()));

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    const std::string fname(filename);

    // Route 1 (anchor): the full public read() path.
    //   read() -> readHeader() -> parse() -> ply_parser::parse()
    //          -> parse_scalar_property<float>() -> vertexScalarPropertyCallback<float>()
    // This is the exact crash path from the report; the memcpy into
    // cloud_->data is driven entirely by the parsed header/body, so a buffer
    // whose allocated size disagrees with the number of scalar-property writes
    // overflows here regardless of the declared vertex count.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(fname, cloud_blob);
    }

    // Route 2 (sibling path): drive readHeader() directly. This exercises the
    // same scalarPropertyDefinitionCallback / vertexScalarPropertyCallback
    // dispatch wiring, but stops before the body-size reconciliation that
    // read() performs afterwards -- a different entry into the same region.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        // Signature: readHeader(file_name, cloud, origin, orientation,
        //                       ply_version, data_type, data_idx, offset)
        reader.readHeader(fname, cloud_blob, origin, orientation,
                          ply_version, data_type, data_idx, 0);
    }

    // Route 3 (re-entrant use): reuse a single reader across two reads. The
    // callback machinery captures `this` and member state (cloud_,
    // vertex_count_, vertex_offset_before_, range_grid_); a second parse over
    // the same (mutated) input can reach the vertex callback with stale offset
    // state, another way of violating the buffer-size assumption behind the
    // memcpy.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 a;
        reader.read(fname, a);
        pcl::PCLPointCloud2 b;
        reader.read(fname, b);
    }

    unlink(filename);
    return 0;
}