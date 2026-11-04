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

#include <Eigen/Core>
#include <Eigen/Geometry>

// H2: multi-element header. 'red' declared under one element, 'alpha' under a
// later 'element vertex'. Fields accumulate across elements, so amendProperty's
// assumption that an rgb field was appended within the right context is
// violated by cross-element state that is never validated.
//
// NEW ROUTE: we drive the parse through pcl::PLYReader::readHeader() — a public
// entry point no accepted harness calls — instead of the generic read(). This
// still reaches parse() -> parse_scalar_property_definition -> the uchar alpha
// callback -> amendProperty, but via a header-only path the fix (if placed in
// read()) might not cover.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling bytes from the fuzz input (give libFuzzer full range).
    // These pick WHICH element owns red, the element counts, and whether a
    // second 'element vertex' block appears. We do NOT clamp them to safe
    // values — the whole point is to let the fuzzer violate the assumption.
    uint8_t sel        = data[0];      // selects first-element kind / layout
    uint8_t cnt_first  = data[1];      // count of first element
    uint8_t cnt_vertex = data[2];      // count of the vertex element holding alpha
    uint8_t flags      = data[3];      // misc layout flags

    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;

    // Build a PLY header in-memory, then append the fuzz payload as the body.
    std::string ply;
    ply.reserve(size + 512);

    ply += "ply\n";
    // Format selected by a flag bit so the fuzzer can reach ascii/binary paths.
    switch (flags & 3) {
        case 0: ply += "format ascii 1.0\n"; break;
        case 1: ply += "format binary_little_endian 1.0\n"; break;
        case 2: ply += "format binary_big_endian 1.0\n"; break;
        default: ply += "format binary_little_endian 1.0\n"; break;
    }
    ply += "comment multi-element H2 variant\n";

    // --- First element: the one that (maybe) owns 'red' ---
    // Name of the first element is fuzzer-selectable among a few dialects so
    // that red can live under a non-vertex element (no rgb field appended) or
    // under a first vertex element (rgb appended, then a second vertex block
    // declares alpha).
    const char *first_elem;
    switch (sel % 4) {
        case 0: first_elem = "face";   break;  // red under 'face' -> no rgb field
        case 1: first_elem = "vertex"; break;  // red under first 'vertex'
        case 2: first_elem = "edge";   break;
        default: first_elem = "vertex"; break;
    }

    {
        char line[64];
        std::snprintf(line, sizeof(line), "element %s %u\n",
                      first_elem, (unsigned)cnt_first);
        ply += line;
    }

    // Declare red (and optionally green/blue) under the first element.
    // A flag decides whether red is present at all, so the fuzzer can also
    // produce "no red anywhere, alpha alone" like the original PoC class.
    if (flags & 0x04) {
        if (sel & 0x40)
            ply += "property uchar diffuse_red\n";
        else
            ply += "property uchar red\n";
    }
    if (flags & 0x08) {
        ply += "property uchar green\n";
        ply += "property uchar blue\n";
    }
    // A filler scalar so the first element has a well-formed body stride.
    if (flags & 0x10)
        ply += "property float x\n";

    // --- Second element: the vertex that declares alpha ---
    {
        char line[64];
        std::snprintf(line, sizeof(line), "element vertex %u\n",
                      (unsigned)cnt_vertex);
        ply += line;
    }

    // Optionally give the vertex a coordinate so point_step is non-trivial.
    if (flags & 0x20) {
        ply += "property float x\n";
        ply += "property float y\n";
        ply += "property float z\n";
    }

    // The alpha property: this is what drives the uchar scalar callback that
    // calls amendProperty("rgb","rgba",UINT32). Because red (if present) lives
    // in a *different* element, the rgb field may not be where amendProperty
    // expects — exactly the cross-element violation of H2.
    ply += "property uchar alpha\n";

    // A flag can declare a *second* alpha too (overlaps H1 territory but
    // reached here through the multi-element route).
    if (sel & 0x80)
        ply += "property uchar alpha\n";

    ply += "end_header\n";

    // Append the fuzzer-owned binary/ascii body verbatim (no re-encoding).
    ply.append(reinterpret_cast<const char *>(payload), payload_len);

    // Write to a temp file (readHeader/read take a filename; keep the PoC's
    // bytes-to-API mapping of "whole buffer is the file contents").
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h2.%d", (int)getpid());
    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    pcl::PLYReader reader;
    pcl::PCLPointCloud2 cloud;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;

    // NEW ROUTE: header-only parse entry point. This reaches parse() and the
    // scalar property definition callbacks (and thus amendProperty) without
    // going through the full read() body-decode path.
    int hdr_rc = reader.readHeader(filename, cloud, origin, orientation,
                                   ply_version, data_type, data_idx, 0);

    // Then, on a fresh reader/cloud, drive the SAME bytes through the full
    // read() so the body callbacks (vertexColor/vertexAlpha) run too. On the
    // fixed build (where the known crash is gone) both paths execute and the
    // fuzzer explores onward; on the vulnerable build either path can trip the
    // amendProperty overflow.
    {
        pcl::PLYReader reader2;
        pcl::PCLPointCloud2 cloud2;
        reader2.read(filename, cloud2);

        // Oracle: if the header parse claimed success, the reported point_step
        // must be consistent with the declared field layout. A field whose
        // (offset) exceeds point_step indicates amendProperty / offset
        // bookkeeping produced an inconsistent cloud — a wrong-state bug that
        // no sanitizer flags on its own.
        if (hdr_rc == 0 && cloud.point_step > 0) {
            for (const auto &f : cloud.fields) {
                if (f.offset > cloud.point_step) {
                    std::fprintf(stderr,
                        "[oracle:field-offset] field '%s' offset %u exceeds "
                        "point_step %u\n",
                        f.name.c_str(), (unsigned)f.offset,
                        (unsigned)cloud.point_step);
                    std::abort();
                }
            }
        }
    }

    unlink(filename);
    return 0;
}