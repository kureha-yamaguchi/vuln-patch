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

// H10: Discreet3DSImporter::ReadChunk
//
//   if (pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize()) ...
//
// pcOut->Size is a uint16 read straight from the file (GetI4, but the 3DS chunk
// Size field is read and used in unsigned arithmetic). sizeof(Chunk) == 6 (I2+I4).
// When Size < 6, the subtraction Size - sizeof(Chunk) underflows in unsigned
// arithmetic to a huge value; the comparison against GetRemainingSize then
// behaves in the opposite of the intended way and the trusted length drives
// reads past the buffer. This is the SAME CLASS of root cause as the MTL
// iterator-end bug: a length / position taken from the file is trusted without
// a lower-bound check.
//
// Route: build a 3DS container in the harness (magic 0x4D4D) with a nested chunk
// whose Flag/Size bytes are fuzzer-controlled and set BELOW sizeof(Chunk), then
// drive it through ReadFileFromMemory with the "3ds" hint so the library starts
// inside the 3DS dialect. This is a NEW public entry point into the region
// (3DS loader), distinct from every accepted OBJ/MTL harness.
//
// We force the "3ds" hint explicitly so bytes are never auto-detected into
// OpenGEX/AMF/irrXML (the unrelated crashes we must steer away from).

static void put_u16(unsigned char *p, uint16_t x) {
    p[0] = (unsigned char)(x & 0xFF);
    p[1] = (unsigned char)((x >> 8) & 0xFF);
}

static void put_u32(unsigned char *p, uint32_t x) {
    p[0] = (unsigned char)(x & 0xFF);
    p[1] = (unsigned char)((x >> 8) & 0xFF);
    p[2] = (unsigned char)((x >> 16) & 0xFF);
    p[3] = (unsigned char)((x >> 24) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few bytes to carve the controlling chunk fields.
    if (size < 4) {
        return 0;
    }

    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Carve the controlling fields explicitly from the fuzz bytes and give
    // libFuzzer the whole range (no clamping to "safe" values):
    //   innerFlag : nested chunk Flag (I2)
    //   innerSize : nested chunk Size (the trusted length that underflows)
    uint16_t innerFlag = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t innerSize = (uint16_t)(data[2] | (data[3] << 8));

    // Remaining fuzz bytes become the nested chunk payload so mutations vary
    // the body that the trusted size drives reads over.
    const uint8_t *payload = data + 4;
    size_t payloadLen = size - 4;
    if (payloadLen > 4096) {
        payloadLen = 4096; // keep per-input work small/fast
    }

    // ---- Build the 3DS container in the harness ----
    // Primary chunk: CHUNK_MAIN = 0x4D4D, followed by its I4 size.
    // Nested chunk: fuzzer-controlled Flag + Size (Size driven below 6), payload.
    //
    // sizeof(Discreet3DS::Chunk) == 2 (Flag, I2) + 4 (Size, I4) = 6.
    const size_t headerSize = 6; // 0x4D4D + primary size
    const size_t innerHdr   = 6; // flag + size
    size_t total = headerSize + innerHdr + payloadLen;

    unsigned char *buf = (unsigned char *)malloc(total);
    if (!buf) {
        return 0;
    }

    size_t off = 0;
    // Primary chunk header
    put_u16(buf + off, 0x4D4D);                  off += 2;
    put_u32(buf + off, (uint32_t)total);         off += 4;
    // Nested chunk header (the controlling fields, UNCLAMPED)
    put_u16(buf + off, innerFlag);               off += 2;
    put_u32(buf + off, (uint32_t)innerSize);     off += 4;
    // Nested chunk payload
    if (payloadLen) {
        memcpy(buf + off, payload, payloadLen);
        off += payloadLen;
    }

    try {
        Importer importer;
        // Explicit "3ds" hint: forces the 3DS loader, keeps bytes out of the
        // auto-detected OpenGEX/AMF/irrXML parsers (the unrelated bugs).
        const aiScene *sc = importer.ReadFileFromMemory(
            buf, total,
            aiProcessPreset_TargetRealtime_Quality,
            "3ds");
        (void)sc;
    } catch (...) {
        free(buf);
        return 0;
    }

    free(buf);
    return 0;
}