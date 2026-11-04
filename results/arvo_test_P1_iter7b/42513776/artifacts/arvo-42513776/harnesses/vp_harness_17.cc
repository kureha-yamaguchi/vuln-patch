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
// Root cause (shared with the MD5 SkipSpacesAndLineEnd overrun): a length/offset
// field is trusted from the file without a lower-bound check. ReadChunk does
//     pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize()
// where Size is a file-controlled uint32. For Size < sizeof(Chunk) (==6) the
// subtraction underflows to a huge unsigned value, so the "too large" guard is
// defeated or inverted and subsequent chunk walking reads past end-of-data,
// exactly the same "scan/offset trusts a value that may be out of range" flaw.
//
// We build a minimal .3ds container in the harness: primary chunk Flag 0x4D4D
// with a fuzzer-owned Size field and fuzzer-owned trailing bytes, and route it
// through the 3DS importer via ReadFileFromMemory with hint "3ds".
//
// We deliberately use no post-processing (0 flags) to avoid driving unrelated
// post-process stages (e.g. RemoveRedundantMaterials) that have their own bugs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a chunk header's worth of fuzzer bytes to shape the Size.
    if (size < 6) {
        return 0;
    }

    // Build a .3ds buffer:
    //   [0..1]  Flag = 0x4D4D  (CHUNK_MAIN / primary)
    //   [2..5]  Size = fuzzer-controlled little-endian uint32 (NOT clamped)
    //   [6..]   remaining fuzzer bytes spliced in as chunk payload
    //
    // The fuzzer owns Size entirely, including values < 6 that trigger the
    // unsigned underflow in ReadChunk's bound check.

    size_t payloadLen = size - 6;
    size_t bufLen = 6 + payloadLen;

    uint8_t *buf = (uint8_t *)malloc(bufLen);
    if (!buf) {
        return 0;
    }

    // Fixed primary chunk magic.
    buf[0] = 0x4D;
    buf[1] = 0x4D;

    // Size field: carve directly from the first fuzz bytes, verbatim,
    // little-endian, no clamping.
    buf[2] = data[2];
    buf[3] = data[3];
    buf[4] = data[4];
    buf[5] = data[5];

    // Splice remaining fuzz bytes as the chunk body / subsequent chunks.
    if (payloadLen) {
        memcpy(buf + 6, data + 6, payloadLen);
    }

    {
        Importer importer;
        // 3DS route; no post-processing to keep the stack inside the loader.
        importer.ReadFileFromMemory(buf, bufLen, 0, "3ds");
    }

    free(buf);

    // Anchor: also drive the ORIGINAL PoC bytes through the generic/default
    // path so the recorded md5mesh seed still reaches its parser site.
    // Keep the reference harness's exact byte->API mapping for this call.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size, 0, nullptr);
    }

    return 0;
}