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
// Root cause (shared with the MD5 header scan): a length/size field taken
// from the file is trusted without a lower-bound check. In ReadChunk:
//
//     pcOut->Size = stream->GetI4();
//     if (pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize())
//
// When pcOut->Size < sizeof(Chunk) the unsigned subtraction underflows to a
// huge value and the "too large" guard is bypassed in the wrong direction (or
// drives later reads past the buffer). We drive the 3DS binary importer by
// building a minimal primary chunk header (Flag 0x4D4D) and letting the fuzzer
// own the Size field and following bytes.
//
// We force the "3ds" hint so the 3DS importer is selected directly and no
// auto-detection path (OBJ / OpenGEX / etc.) is taken, and we use a cheap
// post-process flag so the RemoveRedundantMaterials assertion path is not
// driven.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve the controlling field: the 3DS primary chunk Size (uint32 LE).
    // Give libFuzzer the whole range for it -- do not clamp.
    if (size < 4) {
        return 0;
    }

    // 3DS binary container:
    //   offset 0: Flag  (uint16 LE) = 0x4D4D  (CHUNK_MAIN / primary)
    //   offset 2: Size  (uint32 LE) = fuzzer-controlled (the field that matters)
    //   offset 6..: payload / further chunks (fuzzer-controlled)
    //
    // Discreet3DS::Chunk is { uint16 Flag; uint32 Size } = 6 bytes.
    // A Size < 6 makes (Size - sizeof(Chunk)) underflow inside ReadChunk.

    // Take the Size field from the first 4 fuzz bytes verbatim.
    uint32_t chunkSize =
        (uint32_t)data[0] |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) |
        ((uint32_t)data[3] << 24);

    const uint8_t *payload = data + 4;
    size_t payloadLen = size - 4;

    // Build the container in-harness.
    size_t bufLen = 6 + payloadLen;
    uint8_t *buf = (uint8_t *)malloc(bufLen);
    if (!buf) {
        return 0;
    }

    // Flag = 0x4D4D (primary chunk), little-endian.
    buf[0] = 0x4D;
    buf[1] = 0x4D;
    // Size = fuzzer-controlled (the lower-bound-less field), little-endian.
    buf[2] = (uint8_t)(chunkSize & 0xFF);
    buf[3] = (uint8_t)((chunkSize >> 8) & 0xFF);
    buf[4] = (uint8_t)((chunkSize >> 16) & 0xFF);
    buf[5] = (uint8_t)((chunkSize >> 24) & 0xFF);

    if (payloadLen) {
        memcpy(buf + 6, payload, payloadLen);
    }

    // Initialise the library once.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    Importer importer;
    // Hint "3ds" routes straight to the Discreet3DS importer, avoiding
    // auto-detection into OBJ/OpenGEX/etc. No post-processing beyond the
    // cheapest flag so we never reach RemoveRedundantMaterials.
    const aiScene *sc = importer.ReadFileFromMemory(
        buf, bufLen, aiProcess_ValidateDataStructure, "3ds");
    (void)sc;

    free(buf);
    return 0;
}