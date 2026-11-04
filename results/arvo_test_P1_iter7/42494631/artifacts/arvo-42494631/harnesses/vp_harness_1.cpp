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

// H2: multi-element PLY header where 'red' (if present at all) is declared in a
// different element than 'alpha', or where two vertex elements accumulate fields
// across element boundaries. amendProperty("rgb","rgba",...) assumes an rgb field
// was appended; cross-element state never validates this, so the reverse-iterator
// search can reach rend() and dereference before fields.begin().
//
// We build the fixed PLY scaffold in the harness and splice fuzz-controlled bytes
// into the element names, counts and the binary body — giving libFuzzer the whole
// range of those controlling fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve controlling fields explicitly from the first bytes.
    // Element name owning the "other" (first) element — one sanitized char.
    // Counts for each element are file-controlled (not clamped to safe values).
    uint8_t name_sel   = data[0];
    uint8_t count_a    = data[1];              // count for first element
    uint8_t count_b    = data[2];              // count for vertex element
    uint8_t layout     = data[3];              // selects which color props appear where
    uint8_t format_sel = data[4];              // ascii / little / big
    // remaining bytes form the body payload
    const uint8_t *body = data + 5;
    size_t body_len = size - 5;

    // Build an element name from a small alphabet so it stays a legal PLY token
    // but is still fuzz-selected.
    static const char alphabet[] = "vertexfacedgsamplnumrgb";
    char ename[8];
    for (int i = 0; i < 6; ++i)
        ename[i] = alphabet[(name_sel + i * 7u + i) % (sizeof(alphabet) - 1)];
    ename[6] = '\0';

    std::string header;
    header += "ply\n";
    switch (format_sel % 3) {
        case 0: header += "format ascii 1.0\n"; break;
        case 1: header += "format binary_little_endian 1.0\n"; break;
        default: header += "format binary_big_endian 1.0\n"; break;
    }

    char line[128];

    // First element: fuzz-chosen name and count. Depending on 'layout', red/green/blue
    // may be placed here (so an rgb field gets appended under a non-vertex / first
    // element) or omitted entirely.
    snprintf(line, sizeof(line), "element %s %u\n", ename, (unsigned)count_a);
    header += line;

    if (layout & 0x01) header += "property uchar red\n";
    if (layout & 0x02) header += "property uchar green\n";
    if (layout & 0x04) header += "property uchar blue\n";
    // A plain coordinate so the element is non-empty even without colors.
    header += "property float x\n";

    // Second element: a real 'vertex' element declaring alpha. This forces the
    // uchar color/alpha branch which calls amendProperty("rgb","rgba",...).
    snprintf(line, sizeof(line), "element vertex %u\n", (unsigned)count_b);
    header += line;

    // Optionally also put red here (so alpha-with-red-in-same-element) or not,
    // driven by layout, to exercise both the missing-rgb and present-rgb states.
    if (layout & 0x08) header += "property uchar red\n";
    if (layout & 0x10) header += "property float y\n";
    header += "property uchar alpha\n";
    // A second alpha occasionally, to probe the duplicate-rename sibling too.
    if (layout & 0x20) header += "property uchar alpha\n";

    header += "end_header\n";

    // Splice the fuzz body after the header.
    std::string full = header;
    full.append(reinterpret_cast<const char *>(body), body_len);

    // Write to a temp file and drive the real public API, matching the reference
    // harness's bytes-to-API mapping (file-based reader.read).
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/ply_h2_fuzz.%d", (int)getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(full.data(), 1, full.size(), fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
    return 0;
}