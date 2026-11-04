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

// H5: drive the PLY list-property / multi-element path through the public
// PLYReader::read entry point. We keep the reference harness's exact
// byte-to-API mapping (raw bytes written to a temp file, then read()) so the
// recorded PoC still reaches the anchored callback, and ALSO exercise a second
// route: a synthetic multi-element (vertex + face list) PLY container spliced
// with fuzz-controlled element counts and body tokens, driven through
// readHeader() + read() before the anchored call runs on the fixed build.

static void write_and_read(const uint8_t *buf, size_t len)
{
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);

    // Route A: full read path (readHeader + body parse, list callbacks).
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    // Route B: header-only parse through a fresh reader instance, so that the
    // multi-element layout is walked via readHeader's own parse() chain.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0, data_type = 0, data_idx = 0;
        unsigned int data_offset = 0;
        reader.readHeader(filename, cloud_blob, origin, orientation,
                          ply_version, data_type,
                          data_offset, 0);
    }

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- Anchor: feed the PoC bytes to read() exactly like the reference ---
    write_and_read(data, size);

    // --- Explore: build a multi-element (vertex + face list) PLY whose
    //     element counts and body tokens are carved from the fuzz bytes,
    //     so the fuzzer starts inside the list-property dialect (H5). ---
    if (size >= 4) {
        // Carve controlling fields; give libFuzzer the full range (no clamp
        // to safe values beyond preventing absurd allocation sizes).
        unsigned int vcount = (unsigned int)data[0] | ((unsigned int)data[1] << 8);
        unsigned int fcount = (unsigned int)data[2] | ((unsigned int)data[3] << 8);

        // Avoid pathological huge header-declared allocations that would just
        // OOM the harness rather than exercise the overflow; still leave a
        // wide mismatch range between declared counts and body token counts.
        vcount %= 4096u;
        fcount %= 4096u;

        std::string ply;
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

        // Append the fuzz payload (from byte 4 onward) as the raw ASCII body.
        // These tokens drive how many scalar / list values the parser actually
        // yields, independent of the declared counts above — exactly the
        // mismatch the root cause relies on.
        if (size > 4) {
            ply.append(reinterpret_cast<const char *>(data + 4), size - 4);
        }
        ply += "\n";

        write_and_read(reinterpret_cast<const uint8_t *>(ply.data()), ply.size());
    }

    return 0;
}