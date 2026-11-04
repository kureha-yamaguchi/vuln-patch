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

// H7: pcl::PLYReader::rangeGridVertexIndicesCallback via the range_grid dialect.
//
// Route: build a PLY header that declares an 'element vertex N' block followed by
// an 'element range_grid M' block with 'property list uchar int vertex_indices'.
// The range_grid body lists, for each grid cell, a count followed by that many
// indices into the vertex array. The library trusts those indices without
// validating them against the vertex count N -- the same class of "trust
// header-derived state" that drives the amendProperty bug.
//
// The fuzzer owns N, M and the index list payload, so libFuzzer can freely vary
// the indices (including out-of-range values) and the vertex count.
//
// This drives PLYReader::read through the range_grid callback path, which no
// accepted harness exercises, before reaching any color/alpha branch.

static void init_once()
{
    static bool done = false;
    if (!done) {
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size < 4)
        return 0;

    // Carve controlling fields from the first bytes; give the fuzzer the full
    // range (do not clamp to "safe" values).
    uint32_t vertex_count = static_cast<uint32_t>(data[0]);                 // N
    uint32_t grid_count   = static_cast<uint32_t>(data[1]);                 // M
    // keep the generated file bounded so execution stays fast
    if (vertex_count > 64)  vertex_count %= 64;
    if (grid_count   > 64)  grid_count   %= 64;

    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    std::string ply;
    ply.reserve(payload_len + 512);

    // Fixed container: ascii range_grid dialect.
    ply += "ply\n";
    ply += "format ascii 1.0\n";

    // vertex element with a single float x so each vertex consumes one token.
    ply += "element vertex ";
    ply += std::to_string(vertex_count);
    ply += "\n";
    ply += "property float x\n";
    ply += "property float y\n";
    ply += "property float z\n";

    // range_grid element: list of vertex indices.
    ply += "element range_grid ";
    ply += std::to_string(grid_count);
    ply += "\n";
    ply += "property list uchar int vertex_indices\n";
    ply += "end_header\n";

    // Vertex body: N lines of "0 0 0".
    for (uint32_t i = 0; i < vertex_count; ++i)
        ply += "0 0 0\n";

    // range_grid body: M lines. Each line is "<count> <idx> <idx> ...".
    // Derive counts and indices directly from the fuzz payload so the indices
    // can be arbitrary (including >= vertex_count), exercising the unvalidated
    // index-into-vertex-array assumption.
    size_t p = 0;
    for (uint32_t g = 0; g < grid_count; ++g)
    {
        // number of indices for this grid cell (0..7)
        uint32_t cnt = 0;
        if (p < payload_len)
            cnt = payload[p++] & 0x7;

        ply += std::to_string(cnt);
        for (uint32_t k = 0; k < cnt; ++k)
        {
            uint32_t idx;
            if (p + 1 < payload_len) {
                idx = (static_cast<uint32_t>(payload[p]) << 8) |
                       static_cast<uint32_t>(payload[p + 1]);
                p += 2;
            } else if (p < payload_len) {
                idx = payload[p++];
            } else {
                idx = 0;
            }
            ply += " ";
            ply += std::to_string(idx);
        }
        ply += "\n";
    }

    // Write to a temp file and feed the real public API, exactly as the
    // reference harness turns bytes into input (file path -> reader.read).
    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_rg.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    std::fwrite(ply.data(), 1, ply.size(), fp);
    std::fclose(fp);

    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    }

    // Exercise a second public entry point over the same bytes: loadPLYFile,
    // which routes through PLYReader::read/readHeader/parse as well. This opens
    // the range_grid parse path through a different front door.
    {
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::io::loadPLYFile(filename, cloud_blob2);
    }

    unlink(filename);
    return 0;
}