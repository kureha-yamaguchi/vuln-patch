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

// H2: parse_scalar_property<float> (ascii branch).
// Route: PLYReader::read(data,size) -> readHeader -> parse -> parse_scalar_property
//        (ascii_format) -> vertexScalarPropertyCallback<float> -> OOB write.
//
// ANCHOR: feed the raw fuzz bytes to reader.read() exactly as the reference
//         harness does, so the recorded PoC remains a valid trigger.
// EXPLORE: additionally synthesise an ascii-PLY whose declared vertex count
//          and whose number of body tokens are carved directly from the fuzz
//          bytes (unclamped), so more scalar tokens than
//          (vertex_count * properties) overflow cloud_->data.

static void write_file(const char *name, const uint8_t *buf, size_t len)
{
    FILE *fp = fopen(name, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, 1, len, fp);
    fclose(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- ANCHOR: exact reference byte-to-API mapping ----
    {
        char filename[256];
        sprintf(filename, "/tmp/libfuzzer_anchor.%d", (int)getpid());
        write_file(filename, data, size);

        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);

        unlink(filename);
    }

    // ---- EXPLORE: ascii PLY with fuzzer-controlled count vs. token stream ----
    // Carve controlling fields from the first bytes; leave full range to fuzzer.
    if (size >= 4)
    {
        // Declared vertex count: 16 bits from the input, unclamped (0..65535).
        uint32_t vertex_count =
            (uint32_t)data[0] | ((uint32_t)data[1] << 8);

        // Number of float properties per vertex (1..4) drives point_step and
        // vertex_offset layout; the fuzzer owns this nibble.
        uint32_t nprops = (data[2] & 0x03) + 1;

        // Remaining bytes become the ascii float-token body. Their count is NOT
        // tied to vertex_count*nprops, so the body may yield many more scalar
        // values than the header-sized buffer can hold.
        const uint8_t *body = data + 3;
        size_t body_len = size - 3;

        // Build the header + ascii body in memory.
        std::string ply;
        ply.reserve(128 + body_len * 4);
        ply += "ply\n";
        ply += "format ascii 1.0\n";
        ply += "element vertex ";
        {
            char num[16];
            snprintf(num, sizeof(num), "%u", vertex_count);
            ply += num;
        }
        ply += "\n";
        static const char *names[4] = { "x", "y", "z", "w" };
        for (uint32_t p = 0; p < nprops; ++p)
        {
            ply += "property float32 ";
            ply += names[p];
            ply += "\n";
        }
        ply += "end_header\n";

        // Emit ascii float tokens derived from the fuzz payload. Each payload
        // byte becomes one whitespace-separated numeric token so the ascii
        // parser invokes parse_scalar_property<float> once per token.
        for (size_t i = 0; i < body_len; ++i)
        {
            char tok[8];
            snprintf(tok, sizeof(tok), "%d ", (int)body[i]);
            ply += tok;
        }
        ply += "\n";

        char filename[256];
        sprintf(filename, "/tmp/libfuzzer_explore.%d", (int)getpid());
        write_file(filename,
                   reinterpret_cast<const uint8_t *>(ply.data()),
                   ply.size());

        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read(filename, cloud_blob2);

        unlink(filename);
    }

    return 0;
}