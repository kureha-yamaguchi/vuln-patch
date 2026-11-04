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

// H5: drive PLY list-property / multi-element parsing through PLYReader::read
// and PLYReader::readHeader, plus the polygon-mesh read path, which walks the
// body with cloud_->data allocated from header-declared element counts. The
// list-property callback writes per-element values whose count comes from the
// data stream; the declared element count is assumed to bound those writes.
//
// Anchor: the recorded PoC is passed to PLYReader::read exactly as the
// reference harness does (write bytes to a temp file, read it). Then we EXPLORE
// by also constructing a synthetic multi-element / list-property PLY whose
// counts are carved from the fuzz bytes and feeding it through the mesh read
// path (PolygonMesh), a route no accepted harness exercises.

static void run_ply_bytes(const uint8_t *buf, size_t len) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h5.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    fwrite(buf, 1, len, fp);
    fclose(fp);

    // Primary anchored route: PLYReader::read (same byte->API mapping as ref).
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    // Sibling route: full PolygonMesh read path (walks faces / list properties).
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        reader.read(filename, mesh);
    }

    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // 1) ANCHOR: feed the raw PoC bytes to the API exactly like the reference.
    run_ply_bytes(data, size);

    // 2) EXPLORE: build a multi-element / list-property PLY variant whose
    //    element counts and list counts are carved from the fuzz bytes, so the
    //    fuzzer starts inside the list-property dialect (H5) and can overflow
    //    the body-driven write index against the header-sized allocation.
    if (size >= 4) {
        // Carve controlling fields; give the fuzzer the whole range (no clamp).
        unsigned vcount = (unsigned)data[0] | ((unsigned)data[1] << 8);
        unsigned fcount = (unsigned)data[2] | ((unsigned)data[3] << 8);

        std::string ply;
        ply += "ply\n";
        ply += "format ascii 1.0\n";
        ply += "element vertex ";
        {
            char num[32];
            snprintf(num, sizeof(num), "%u", vcount);
            ply += num;
        }
        ply += "\n";
        ply += "property float x\n";
        ply += "property float y\n";
        ply += "property float z\n";
        ply += "element face ";
        {
            char num[32];
            snprintf(num, sizeof(num), "%u", fcount);
            ply += num;
        }
        ply += "\n";
        ply += "property list uchar int vertex_indices\n";
        ply += "end_header\n";

        // Body: fuzzer owns the actual token stream (vertex scalars, then
        // face list counts and indices). We splice the remaining fuzz bytes in
        // as whitespace-separated numeric-ish tokens so the body token count is
        // driven by the input, not by the declared counts.
        const uint8_t *payload = data + 4;
        size_t plen = size - 4;
        for (size_t i = 0; i < plen; ++i) {
            uint8_t b = payload[i];
            // Map each byte to a digit/space so we emit a long stream of
            // scalar/list tokens; this lets the number of parsed values exceed
            // (declared_count * stride) when counts are small.
            if ((b & 7) == 0)
                ply += ' ';
            else {
                char c = '0' + (b % 10);
                ply += c;
            }
            // Periodically inject whitespace to split tokens.
            if ((b & 0x1f) == 0x1f)
                ply += '\n';
        }
        ply += "\n";

        run_ply_bytes(reinterpret_cast<const uint8_t *>(ply.data()), ply.size());
    }

    return 0;
}