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
static void run_read(const std::string &path, const uint8_t *buf, size_t n)
{
    FILE *fp = fopen(path.c_str(), "wb");
    if (!fp)
        return;
    if (n)
        fwrite(buf, 1, n, fp);
    fclose(fp);

    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    reader.read(path, cloud_blob);
    unlink(path.c_str());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    // ----------------------------------------------------------------
    // ROUTE 1 (anchor): feed the raw fuzz bytes exactly as the reference
    // harness does, so the recorded PoC still reaches the known site
    // through PLYReader::read -> parse -> parse_scalar_property ->
    // vertexScalarPropertyCallback.
    // ----------------------------------------------------------------
    run_read(std::string(filename) + ".raw", data, size);

    // ----------------------------------------------------------------
    // ROUTE 2 (H6): build a container in-harness whose header declares
    // 'element vertex' TWICE with DIFFERENT counts before end_header,
    // then a vertex body. The first count sizes the allocation in
    // endHeaderCallback while a later / redefined count can drive how
    // many vertex rows the body loop advances through -> vertex_count_
    // (or point layout) outgrows the buffer with no bound check.
    //
    // The fuzzer owns both counts and the body; we hand libFuzzer the
    // full integer range for the counts (carved from the first bytes).
    // ----------------------------------------------------------------
    if (size >= 2)
    {
        // Carve two 32-bit-ish counts from the fuzz bytes. Give the
        // fuzzer the whole range (no clamping to "safe" values): the
        // header number parser will accept whatever decimal we print.
        uint32_t count1 = 0, count2 = 0;
        size_t off = 0;
        if (off + 4 <= size) { memcpy(&count1, data + off, 4); off += 4; }
        else                 { count1 = data[off]; off = size; }
        if (off + 4 <= size) { memcpy(&count2, data + off, 4); off += 4; }
        else if (off < size) { count2 = data[off]; off = size; }

        // Remainder of the fuzz input becomes the ASCII vertex body.
        const uint8_t *body = data + off;
        size_t body_len = (off <= size) ? (size - off) : 0;

        std::string ply;
        ply.reserve(256 + body_len);
        ply += "ply\n";
        ply += "format ascii 1.0\n";

        // First element vertex declaration (count1) + a float property.
        ply += "element vertex ";
        ply += std::to_string(count1);
        ply += "\n";
        ply += "property float x\n";
        ply += "property float y\n";
        ply += "property float z\n";

        // Second, duplicate / redefining element vertex declaration
        // (count2) with a DIFFERENT layout — this is the H6 variant.
        ply += "element vertex ";
        ply += std::to_string(count2);
        ply += "\n";
        ply += "property float x\n";

        ply += "end_header\n";

        // Vertex body: use the fuzz remainder directly. If empty,
        // synthesize a handful of numeric rows so the body loop runs.
        if (body_len > 0)
        {
            ply.append(reinterpret_cast<const char *>(body), body_len);
            ply += "\n";
        }
        else
        {
            for (int i = 0; i < 16; ++i)
                ply += "1 2 3\n";
        }

        run_read(std::string(filename) + ".h6",
                 reinterpret_cast<const uint8_t *>(ply.data()),
                 ply.size());
    }

    return 0;
}