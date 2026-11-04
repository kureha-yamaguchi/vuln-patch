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

// H4: drive PLYReader::read through a header declaring integer/color vertex
// properties (uchar red/green/blue, int) so the sibling callbacks
// (vertexColorScalarPropertyCallback / vertexIntensityCallback style) write
// into cloud_->data at the same computed offset with the same unchecked
// bound assumption as the crashing float path.
//
// ANCHOR: feed the raw (data, size) to PLYReader::read exactly as the
// reference harness does (write bytes to a temp file, read it back) — this
// keeps the recorded PoC a valid seed that reproduces the known crash.
//
// EXPLORE: before the anchored read, build an *integer/color* PLY container
// in-memory from the fuzz bytes and run it through the same public read()
// entry point, so on the fixed build the fuzzer starts inside the uchar/int
// dialect and exercises the parallel (uncovered) property callbacks.

static void write_and_read(const uint8_t *buf, size_t n)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.%ld", getpid(), (long)n);

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (n)
        fwrite(buf, 1, n, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ------------------------------------------------------------------
    // ROUTE H4: construct an integer/color-vertex PLY whose declared vertex
    // count and whose body token count are both fuzzer-controlled, so the
    // body can yield more scalar values than (vertex_count * properties).
    // This drives the uchar/int vertex property callbacks, not the float one.
    // ------------------------------------------------------------------
    {
        // Carve the controlling vertex count straight from the fuzz bytes
        // (give the fuzzer the whole range -- do not clamp to a "safe" value).
        unsigned vcount = 0;
        if (size >= 2)
            vcount = (unsigned)data[0] | ((unsigned)data[1] << 8);
        // keep it small-ish so the allocation is tiny and the overflow is
        // reachable with modest body data, but still fuzzer-driven.
        vcount %= 1024u;

        std::string ply;
        ply += "ply\n";
        ply += "format ascii 1.0\n";
        char hdr[128];
        snprintf(hdr, sizeof(hdr), "element vertex %u\n", vcount);
        ply += hdr;
        // Integer / color vertex properties -> the sibling callbacks.
        ply += "property uchar red\n";
        ply += "property uchar green\n";
        ply += "property uchar blue\n";
        ply += "property int label\n";
        ply += "property uchar intensity\n";
        ply += "end_header\n";

        // Body: splice the remaining fuzz bytes as whitespace-separated
        // integer tokens. The number of tokens is driven by the fuzz input,
        // independent of vcount, so the body can over-run the allocation.
        const uint8_t *body = (size > 2) ? data + 2 : data;
        size_t bodylen = (size > 2) ? size - 2 : 0;

        // Emit integer tokens derived from the bytes. Keep each small (0..255)
        // for uchar fields but let the fuzzer's mutations supply the quantity
        // and ordering; emit a generous number of tokens.
        ply.reserve(ply.size() + bodylen * 4 + 16);
        for (size_t i = 0; i < bodylen; ++i)
        {
            char tok[8];
            int v = (int)body[i];
            int len = snprintf(tok, sizeof(tok), "%d ", v);
            if (len > 0)
                ply.append(tok, (size_t)len);
            if ((i & 15) == 15)
                ply.push_back('\n');
        }
        ply.push_back('\n');

        write_and_read(reinterpret_cast<const uint8_t *>(ply.data()), ply.size());
    }

    // ------------------------------------------------------------------
    // ANCHOR: reproduce the reference harness byte-to-API mapping exactly so
    // the recorded PoC still reaches the original crash site. Done last so
    // that on the FIXED build (no crash here) the whole harness, including
    // the H4 exploration above, has already run.
    // ------------------------------------------------------------------
    write_and_read(data, size);

    return 0;
}