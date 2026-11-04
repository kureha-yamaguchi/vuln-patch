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

// Build a 3DS container around fuzzer-controlled chunk header bytes so that
// Discreet3DSImporter::ReadChunk sees a Size field driven straight from the
// input. ReadChunk does:  pcOut->Size - sizeof(Discreet3DS::Chunk) > remaining
// with unsigned arithmetic, so a Size < sizeof(Chunk) underflows and the
// "too large" guard is bypassed -- the SAME "trusted length from file" class
// of unchecked assumption as the MTL iterator bugs, but in a different file
// (3DSLoader.cpp) reached through the ".3ds" dialect rather than OBJ/MTL.
//
// This opens a genuinely new route into the region: a different public entry
// point selection (pHint="3ds"), a different importer subsystem, and a crash
// (if any) with a 3DS stack rather than an OBJ/MTL one.

static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // A 3DS chunk header is 6 bytes: u16 Flag + u32 Size.
    // We need enough fuzz bytes to control the nested chunk's Flag/Size.
    if (size < 6) {
        return 0;
    }

    // Carve the nested chunk's Flag (16-bit id) and Size (32-bit) directly
    // from the first fuzz bytes -- give libFuzzer the whole range, including
    // Size values below sizeof(Chunk) which trigger the unsigned underflow.
    uint16_t nestedFlag = (uint16_t)(data[0] | (data[1] << 8));
    uint32_t nestedSize = (uint32_t)(data[2] | (data[3] << 8) |
                                     (data[4] << 16) | (data[5] << 24));

    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;

    // Build the 3DS file:
    //   [primary chunk 0x4D4D][size][ nested chunk flag ][ nested size ][ payload ]
    // Primary chunk magic is CHUNK_MAIN = 0x4D4D. The 3DS loader reads the
    // top-level chunk, verifies the magic, then recurses with ReadChunk on
    // nested chunks whose Size field we control.
    //
    // Primary header: u16 flag (0x4D4D) + u32 size.
    const size_t primaryHdr = 6;
    const size_t nestedHdr = 6;

    size_t fileSize = primaryHdr + nestedHdr + payloadLen;
    uint8_t *buf = (uint8_t *)malloc(fileSize);
    if (!buf) {
        return 0;
    }

    // Primary chunk
    put_u16(buf + 0, 0x4D4D);                   // CHUNK_MAIN
    put_u32(buf + 2, (uint32_t)fileSize);       // honest total size

    // Nested chunk (fuzzer-controlled Flag/Size) -- this is the chunk whose
    // Size drives Discreet3DSImporter::ReadChunk's unchecked subtraction.
    put_u16(buf + 6, nestedFlag);
    put_u32(buf + 8, nestedSize);

    // Remaining bytes as nested chunk payload (also fuzzer-controlled).
    if (payloadLen > 0) {
        memcpy(buf + 12, payload, payloadLen);
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    try {
        Importer importer;
        // Drive the 3DS dialect explicitly via the pHint parameter, so the
        // fuzzer starts inside the 3DS loader (ReadChunk) rather than having
        // to discover the format. No OBJ/MTL, no AMF/XML path is touched.
        const aiScene *sc = importer.ReadFileFromMemory(
            buf, fileSize,
            aiProcessPreset_TargetRealtime_Quality,
            "3ds");
        (void)sc;
    } catch (...) {
        free(buf);
        aiDetachLogStream(&stream);
        return 0;
    }

    free(buf);
    aiDetachLogStream(&stream);
    return 0;
}