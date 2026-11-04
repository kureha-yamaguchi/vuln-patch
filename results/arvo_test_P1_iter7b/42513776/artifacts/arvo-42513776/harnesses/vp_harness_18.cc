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
// Root cause (shared with MD5 SkipSpacesAndLineEnd): a length/size field taken
// from the file is trusted without a lower-bound check. ReadChunk computes
//   pcOut->Size - sizeof(Chunk)
// where Size is read straight from the stream. If Size < sizeof(Chunk) (==6),
// the unsigned subtraction underflows to a huge value, and the "> remaining"
// guard is bypassed/mis-evaluated, letting parsing walk past end-of-data —
// the same "length field from file trusted without lower-bound check"
// assumption as the MD5 header scan.
//
// Route: ReadFileFromMemory(data, size, 0, "3ds") -> 3DS InternReadFile ->
// ReadChunk. We build a minimal valid 3DS primary chunk (Flag 0x4D4D) and let
// the fuzzer own the 32-bit Size field and all subsequent bytes.
//
// We pass pFlags = 0 (NOT the TargetRealtime quality preset) so that we do not
// drive the post-processing pipeline (RemoveRedundantMaterials etc.) which has
// its own unrelated defects; and we pass an explicit "3ds" hint so auto-detect
// never routes the bytes to OBJ/other subsystems.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // A 3DS Chunk header is: uint16 Flag, uint32 Size  (6 bytes).
    // The 3DS primary chunk flag is 0x4D4D.
    // We need the fuzzer to control the Size field (the field that underflows),
    // so carve it from the first bytes of the input and splice it in after the
    // fixed magic. Everything after is payload the loader will walk.

    // Minimum: need at least 4 bytes to source a Size value.
    if (size < 4) {
        return 0;
    }

    // Carve the 32-bit Size directly from the fuzz bytes (little-endian as the
    // loader reads it). Give the fuzzer the whole range: do NOT clamp this to a
    // "safe" value — a Size < 6 is exactly what triggers the underflow.
    uint32_t chunkSize =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);

    // Build the container in the harness: fixed primary-chunk magic + the
    // fuzzer-owned Size + the remaining fuzz bytes as chunk payload.
    const uint8_t *payload = data + 4;
    size_t payloadLen = size - 4;

    // header = 2 (Flag 0x4D4D) + 4 (Size) + payload
    size_t bufLen = 6 + payloadLen;
    uint8_t *buf = (uint8_t *)malloc(bufLen);
    if (!buf) {
        return 0;
    }

    // Primary chunk flag 0x4D4D, little-endian.
    buf[0] = 0x4D;
    buf[1] = 0x4D;
    // Size field (controlled by fuzzer; may be < sizeof(Chunk) -> underflow).
    buf[2] = (uint8_t)(chunkSize & 0xFF);
    buf[3] = (uint8_t)((chunkSize >> 8) & 0xFF);
    buf[4] = (uint8_t)((chunkSize >> 16) & 0xFF);
    buf[5] = (uint8_t)((chunkSize >> 24) & 0xFF);
    if (payloadLen) {
        memcpy(buf + 6, payload, payloadLen);
    }

    {
        Importer importer;
        // pFlags = 0: no post-processing pipeline, so we stay inside the
        // importer/parser region and avoid unrelated post-process defects.
        // Explicit "3ds" hint: force the 3DS binary dialect, no auto-detect.
        const aiScene *sc = importer.ReadFileFromMemory(buf, bufLen, 0, "3ds");
        (void)sc;
    }

    free(buf);
    return 0;
}