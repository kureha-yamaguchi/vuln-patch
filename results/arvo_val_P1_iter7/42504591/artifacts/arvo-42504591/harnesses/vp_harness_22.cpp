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
#include <unistd.h>
#include <string>

// Write a buffer to a temp file and run PLYReader::read on it.
static void run_read(const uint8_t *buf, size_t len)
{
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h4.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    // Public entry point; identical byte-to-file mapping as the reference harness.
    reader.read(filename, cloud_blob);
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    // --- Route 1 (NEW ROUTE: H4 variant) ---------------------------------
    // Build a PLY in-harness whose vertex element declares INTEGER / COLOR
    // scalar properties (uchar red/green/blue, int). vertexScalarPropertyCallback
    // instantiations for these types perform the same unchecked
    //   memcpy(&cloud_->data[vertex_count_*point_step + vertex_offset_before_], ...)
    // The fuzzer OWNS the declared vertex count and the body token stream, so the
    // number of parsed scalar values can exceed vertex_count*point_step and overflow
    // the buffer that was sized from the header-declared count.

    // Carve a declared vertex count from the first 4 bytes (give the fuzzer the
    // whole range -- do NOT clamp to the number of body rows we emit).
    uint32_t declared =
        (uint32_t)data[0]        |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16)|
        ((uint32_t)data[3] << 24);

    // Selector byte picks which integer/color property layout to declare.
    uint8_t sel = data[4];

    const uint8_t *body = data + 5;
    size_t body_len = size - 5;

    std::string ply;
    ply.reserve(body_len + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    {
        char numbuf[32];
        snprintf(numbuf, sizeof(numbuf), "%u", declared);
        ply += numbuf;
    }
    ply += "\n";

    // Different integer/color property layouts -> different callback
    // instantiations (uchar, int, short, uint) all sharing the overflow site.
    switch (sel & 0x3)
    {
        case 0:
            ply += "property uchar red\n";
            ply += "property uchar green\n";
            ply += "property uchar blue\n";
            break;
        case 1:
            ply += "property int x\n";
            ply += "property int y\n";
            ply += "property int z\n";
            break;
        case 2:
            ply += "property uchar red\n";
            ply += "property uchar green\n";
            ply += "property uchar blue\n";
            ply += "property uchar alpha\n";
            break;
        default:
            ply += "property ushort r\n";
            ply += "property short s\n";
            ply += "property uint u\n";
            break;
    }
    ply += "end_header\n";

    // Splice the fuzz payload directly into the body. The body supplies the
    // whitespace-separated scalar tokens; the fuzzer controls how many tokens
    // appear versus the declared vertex count.
    ply.append(reinterpret_cast<const char *>(body), body_len);

    run_read(reinterpret_cast<const uint8_t *>(ply.data()), ply.size());

    // --- Route 2 (ANCHOR) -------------------------------------------------
    // Feed the raw fuzz bytes to the same public API exactly as the reference
    // harness does, so the recorded PoC still reaches the anchored float path.
    run_read(data, size);

    return 0;
}