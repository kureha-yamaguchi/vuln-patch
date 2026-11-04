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

// H3: drive PLYReader::read with integer-typed vertex properties so that
// vertexScalarPropertyCallback<int>/<uint8_t>/... runs the same unchecked
// memcpy as the float instantiation. We build an ascii PLY whose header
// declares an inflated vertex count but whose data section feeds more (or
// mismatched) scalar values than the data buffer sized from the declared
// per-point step can hold. The fuzzer owns the count and the row values.

static void run_read_file(const uint8_t *buf, size_t len) {
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h3.%d", getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return;
    if (len)
        fwrite(buf, len, 1, fp);
    fclose(fp);

    try {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read(filename, cloud_blob);
    } catch (...) {
        // swallow: library may throw, matches defensive expectation
    }
    unlink(filename);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // --- Route A (new): integer-typed vertex property PLY, built in-harness ---
    // Carve controlling fields from the first bytes, give the fuzzer full range.
    // declared vertex count: 16-bit from the first two bytes (unclamped).
    uint32_t declared_count =
        static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8);
    // selector decides which integer property layout we emit.
    uint8_t sel = data[2];

    const char *prop_block = nullptr;
    switch (sel & 0x7) {
        case 0: prop_block = "property int x\n"; break;
        case 1: prop_block = "property uchar x\n"; break;
        case 2: prop_block = "property int x\nproperty uchar y\n"; break;
        case 3: prop_block = "property short x\nproperty int y\n"; break;
        case 4: prop_block = "property uint x\nproperty uchar y\nproperty char z\n"; break;
        case 5: prop_block = "property char x\n"; break;
        case 6: prop_block = "property ushort x\nproperty int y\n"; break;
        default: prop_block = "property int x\nproperty int y\nproperty int z\n"; break;
    }

    std::string ply;
    ply.reserve(size + 256);
    ply += "ply\n";
    ply += "format ascii 1.0\n";
    ply += "element vertex ";
    ply += std::to_string(declared_count);
    ply += "\n";
    ply += prop_block;
    ply += "end_header\n";

    // The remaining fuzz bytes become the ascii data section. We interpret
    // them as whitespace-separated integer tokens. The number of tokens the
    // fuzzer supplies is independent of declared_count -> the exact mismatch
    // that makes vertex_count_ * point_step + vertex_offset_before_ overrun.
    for (size_t i = 3; i < size; ++i) {
        uint8_t b = data[i];
        // map bytes to small integers and separators to keep tokens parseable
        if (b < 10) {
            ply += '\n';
        } else {
            // emit a numeric token then a space
            int v = static_cast<int>(b) - 128; // allow negatives for signed props
            ply += std::to_string(v);
            ply += ' ';
        }
    }
    ply += '\n';

    run_read_file(reinterpret_cast<const uint8_t *>(ply.data()), ply.size());

    // --- Route B (anchor): feed the raw PoC bytes exactly as reference does ---
    // This preserves the recorded PoC's byte-to-API mapping so the seed still
    // reaches the known float callback site; on the fixed build it runs after
    // Route A has explored the integer instantiations.
    run_read_file(data, size);

    return 0;
}