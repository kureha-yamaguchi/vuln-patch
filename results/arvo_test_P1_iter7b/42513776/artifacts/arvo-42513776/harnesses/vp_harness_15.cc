#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H7: Discreet3DSImporter::ReadChunk
//
// Root cause variant: the 3DS loader reads a file-supplied chunk Size field
// and computes `Size - sizeof(Chunk)` without a lower-bound check.  When Size
// is smaller than sizeof(Discreet3DS::Chunk) (==6) the subtraction underflows
// into a huge unsigned value, and the "is this chunk too large" comparison
// against the remaining stream size is defeated by the wrap-around.  This is
// the same "length/terminator from file trusted without bound" assumption as
// the MD5 header scan, reached through a completely different public route
// (the .3ds binary importer) that no accepted harness has exercised.
//
// We build a minimal .3ds container in the harness: the primary chunk header
// (Flag 0x4D4D) is fixed so the importer routes into the 3DS branch, and the
// Size field + following bytes are carved straight from the fuzz input so the
// fuzzer owns the value that drives the underflow.  The hint "3ds" selects the
// importer directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time library init (quiet; reference harness attaches STDOUT log).
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Need at least a few bytes to carve the controlling Size field.
    if (size < 4) {
        return 0;
    }

    // 3DS primary chunk = 2-byte little-endian Flag + 4-byte little-endian Size,
    // followed by chunk payload.  We emit:
    //   Flag  = 0x4D4D  (CHUNK_MAIN / primary)
    //   Size  = carved from the first 4 fuzz bytes (fuzzer owns it, unclamped)
    //   rest  = remaining fuzz bytes spliced in as payload / sub-chunks
    //
    // By letting the fuzzer control Size directly we give it the whole range,
    // including Size < sizeof(Chunk) (the underflow case) and Size values that
    // wrap the "too large" bound check in ReadChunk.

    // Pull the 4 Size bytes from the front of the fuzz input.
    uint32_t carvedSize =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payloadLen = size - 4;

    // Build the container: 6-byte primary header + payload.
    size_t bufLen = 6 + payloadLen;
    uint8_t *buf = (uint8_t *)malloc(bufLen);
    if (!buf) {
        return 0;
    }

    // Flag = 0x4D4D  (little-endian: 4D 4D)
    buf[0] = 0x4D;
    buf[1] = 0x4D;
    // Size = carvedSize (little-endian), straight from the fuzzer.
    buf[2] = (uint8_t)(carvedSize & 0xFF);
    buf[3] = (uint8_t)((carvedSize >> 8) & 0xFF);
    buf[4] = (uint8_t)((carvedSize >> 16) & 0xFF);
    buf[5] = (uint8_t)((carvedSize >> 24) & 0xFF);

    if (payloadLen) {
        memcpy(buf + 6, payload, payloadLen);
    }

    // Drive the real public API into the 3DS importer via the "3ds" hint.
    // This opens a NEW route into the root-cause region (3DS ReadChunk) that
    // the MD5-oriented harnesses never touch.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf, bufLen, aiProcessPreset_TargetRealtime_Quality, "3ds");
        (void)sc;
    }

    free(buf);
    return 0;
}