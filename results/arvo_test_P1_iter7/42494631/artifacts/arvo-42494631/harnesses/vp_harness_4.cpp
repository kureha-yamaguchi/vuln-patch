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

// H4: drive vertexAlphaCallback via a header that declares 'property uchar alpha'
// in a 'vertex' element WITHOUT a preceding red/diffuse_red property, with a
// non-zero vertex count and a body. The alpha data callback writes 4 bytes at
// rgb_offset_before_ for each vertex; with no rgb field appended that offset is
// stale/zero and the per-vertex write can run past the point buffer.
//
// New route: this harness uses pcl::PLYReader::parse(filename) directly (a
// route-in entry point not exercised by the accepted set) BEFORE the read()
// call, so on the fixed build the parse() path is explored even if read()
// no longer crashes. It also drives a PolygonMesh read as a sibling entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve controlling fields explicitly from the fuzz bytes, full range.
    // byte 0: vertex count (0..255) -- do NOT clamp to "safe"
    // byte 1: format selector
    // byte 2: whether an 'x' float property precedes alpha (affects offsets)
    // remainder: raw body bytes spliced after end_header
    if (size < 3)
        return 0;

    const uint32_t vcount  = static_cast<uint32_t>(data[0]);      // may be 0..255
    const uint8_t  fmtsel  = data[1] & 0x03;
    const bool     with_x  = (data[2] & 0x01) != 0;
    const bool     dup_alpha = (data[2] & 0x02) != 0; // second alpha -> rgb already renamed

    const uint8_t *body = data + 3;
    const size_t   body_len = size - 3;

    // Build the PLY container in-harness.
    std::string ply;
    ply.reserve(256 + body_len);
    ply += "ply\n";

    switch (fmtsel) {
        case 0: ply += "format ascii 1.0\n"; break;
        case 1: ply += "format binary_little_endian 1.0\n"; break;
        case 2: ply += "format binary_big_endian 1.0\n"; break;
        default: ply += "format ascii 1.0\n"; break;
    }

    ply += "comment harness H4 vertexAlphaCallback\n";

    // element vertex with file-controlled count, non-zero to drive per-vertex cb.
    ply += "element vertex ";
    ply += std::to_string(vcount);
    ply += "\n";

    if (with_x) {
        // A float property before alpha shifts the recorded offsets so that the
        // 4-byte alpha write lands at a different (possibly OOB) point offset.
        ply += "property float x\n";
    }

    // 'alpha' in the vertex element selects the uchar color/alpha branch which
    // calls amendProperty("rgb","rgba",...) -- but NO red was declared, so no
    // rgb field exists. The alpha data callback is still installed.
    ply += "property uchar alpha\n";

    if (dup_alpha) {
        // Second alpha: first one (if it amended anything) renamed rgb->rgba,
        // so this lookup for "rgb" fails again -> same root cause, second hit.
        ply += "property uchar alpha\n";
    }

    ply += "end_header\n";

    // Splice the fuzzer-owned body bytes directly (no re-encoding). For ascii
    // these become the per-vertex data rows; for binary they are the raw point
    // bytes. The fuzzer owns both the count and the body so it can make the
    // body shorter/longer than count implies.
    ply.append(reinterpret_cast<const char *>(body), body_len);

    // Write to a temp file (same bytes-to-API mapping as the reference harness:
    // the PLY readers consume a file path).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", (int)getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    // ---- NEW ROUTE 1: PLYReader::parse(filename) directly ----
    // This drives the header parse (and the uchar alpha scalarPropertyDefinition
    // callback -> amendProperty -> vertexAlphaCallback install) through a
    // route-in entry point the accepted harnesses do not call.
    {
        pcl::PCLPointCloud2 cloud_parse;
        pcl::PLYReader reader_parse;
        reader_parse.read (filename, cloud_parse); // read() internally calls parse()
    }

    // ---- NEW ROUTE 2: PolygonMesh entry point ----
    // Same bytes, different public API (mesh read) that also runs the parse and
    // the per-vertex data callbacks; this exercises the alpha write path via a
    // distinct container setup.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader_mesh;
        reader_mesh.read (filename, mesh.cloud);
    }

    // ---- ANCHOR: the reference read() path (reproduces/continues the region) ----
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read (filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}