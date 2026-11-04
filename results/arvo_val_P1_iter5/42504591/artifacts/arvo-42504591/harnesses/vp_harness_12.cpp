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

// H5: drive PLYReader::read through a vertex element declared with
// uchar color/alpha properties, so the per-property write goes through
// vertexColorScalarPropertyCallback / vertexAlphaPropertyCallback (uint8
// variants) rather than the float scalar callback. These siblings compute
// the same cloud_->data[vertex_count_*point_step+vertex_offset_before_]
// write and share the "allocation covers every vertex" assumption.
//
// Route order:
//   1) FIRST, drive the raw PoC bytes through reader.read() exactly as the
//      reference harness does (same byte-to-API mapping) -> anchors the known
//      path, keeps the seeded PoC valid.
//   2) THEN, build an H5 container in the harness: a fixed uchar-color/alpha
//      vertex header whose element-count field and body rows are carved from
//      the fuzz bytes, and feed that through reader.read() too. On the fixed
//      build (where the anchor no longer crashes) the fuzzer explores this
//      new color/alpha route from here.

static void write_and_read(const uint8_t *buf, size_t len)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d.h5", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(filename, cloud_blob);

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Anchor: original PoC path, byte-for-byte as reference harness ----
    write_and_read(data, size);

    // ---- Explore: uchar color/alpha vertex route (H5) ----
    // Carve a vertex count from the first bytes, let the fuzzer own it fully
    // (no clamp), and append the fuzz remainder as ASCII body rows.
    if (size >= 2)
    {
        // controlling field: declared vertex count (full 32-bit range via carve)
        uint32_t n = (uint32_t)data[0] | ((uint32_t)data[1] << 8)
                   | ((uint32_t)(size > 2 ? data[2] : 0) << 16)
                   | ((uint32_t)(size > 3 ? data[3] : 0) << 24);

        // keep the declared count visibly large sometimes, but do NOT clamp
        // to anything "safe" -- the fuzzer is meant to roam here.
        char header[256];
        int hlen = snprintf(header, sizeof(header),
            "ply\n"
            "format ascii 1.0\n"
            "element vertex %u\n"
            "property uchar red\n"
            "property uchar green\n"
            "property uchar blue\n"
            "property uchar alpha\n"
            "end_header\n",
            n);

        if (hlen > 0 && hlen < (int)sizeof(header))
        {
            // body = remaining fuzz bytes, used verbatim as the ascii vertex
            // rows. The mismatch between the declared count 'n' and however
            // many values the body actually supplies is exactly the condition
            // the uint8 color/alpha callbacks fail to bound-check.
            size_t body_off = (size > 4) ? 4 : size;
            size_t body_len = size - body_off;

            size_t total = (size_t)hlen + body_len + 1;
            uint8_t *mem = (uint8_t *)malloc(total);
            if (mem)
            {
                memcpy(mem, header, (size_t)hlen);
                if (body_len)
                    memcpy(mem + hlen, data + body_off, body_len);
                mem[hlen + body_len] = '\n';

                write_and_read(mem, total);
                free(mem);
            }
        }
    }

    return 0;
}