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

// H4: PLYReader::objInfoCallback (num_cols / num_rows handling in parse).
//
// Route: build an ASCII PLY header that declares 'element vertex N' and then,
// AFTER the element sizing, emits 'obj_info num_cols M' / 'obj_info num_rows R'
// with M*R != N. objInfoCallback overwrites cloud_->width/height, so the
// allocation derived from the element count becomes inconsistent with the
// dimensions, and vertex_count_ can run past data.size() during the body.
//
// The fuzzer owns N, M, R and the body payload; we never clamp them to "safe"
// values so libFuzzer can explore the mismatch freely.
//
// We reach the region through pcl::PLYReader::read (the public funnel that
// calls readHeader -> parse -> ply_parser::parse -> parse_scalar_property ->
// vertexScalarPropertyCallback<float>), but via the obj_info header dialect
// that the recorded PoC does not use.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes plus some payload.
    if (size < 12)
        return 0;

    // Carve the controlling integers from the leading bytes. Give the fuzzer
    // the whole range (modulo a readable string form). No clamping to "safe".
    uint32_t n_raw = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                     ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    uint32_t cols_raw = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                        ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
    uint32_t rows_raw = (uint32_t)data[8] | ((uint32_t)data[9] << 8) |
                        ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);

    // Keep the declared element count in a modest range so the body can supply
    // vertices while the obj_info dimensions diverge wildly from it.
    unsigned long vertex_count = (n_raw % 4096u);
    // num_cols / num_rows: let these span a large range so M*R != N and the
    // width/height can overwrite the element-derived sizing.
    unsigned long num_cols = (cols_raw % 70000u);
    unsigned long num_rows = (rows_raw % 70000u);

    const uint8_t *payload = data + 12;
    size_t payload_len = size - 12;

    // Build the PLY container in memory, then hand it to the real reader.
    std::string ply;
    ply.reserve(payload_len + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    // element sizing happens here based on vertex_count ...
    ply += "element vertex ";
    ply += std::to_string(vertex_count);
    ply += "\n";
    ply += "property float x\n";
    // ... then obj_info overwrites width/height AFTER the element declaration,
    // violating the assumption that cloud_->data sizing matches dimensions.
    ply += "obj_info num_cols ";
    ply += std::to_string(num_cols);
    ply += "\n";
    ply += "obj_info num_rows ";
    ply += std::to_string(num_rows);
    ply += "\n";
    ply += "end_header\n";

    // Append the fuzzer-controlled body verbatim. The body supplies the vertex
    // values consumed by parse_scalar_property -> vertexScalarPropertyCallback.
    ply.append(reinterpret_cast<const char *>(payload), payload_len);

    // Write to a temp file (PLYReader::read takes a filename), matching the
    // reference harness's bytes-to-API mapping for the body portion.
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(ply.data(), 1, ply.size(), fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}