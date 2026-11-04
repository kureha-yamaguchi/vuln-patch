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

// Append little-endian helpers writing into a raw byte buffer.
static void put_u16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
}
static void put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- ANCHOR: feed the PoC bytes to the API exactly as the reference
    // harness does, hint == nullptr, so the recorded MTL getFloatValue SEGV
    // still fires immediately on the vulnerable build. ----
    {
        Importer importer;
        try {
            importer.ReadFileFromMemory(data, size,
                aiProcessPreset_TargetRealtime_Quality, nullptr);
        } catch (...) {
            // swallow library exceptions; keep harness alive
        }
    }

    // ---- EXPLORE: H10 — Discreet3DSImporter::ReadChunk trusts the chunk
    // Size field; 'pcOut->Size - sizeof(Chunk)' underflows (unsigned) when
    // Size < sizeof(Chunk) == 6. We build an explicit .3ds container here
    // and splice fuzzer-controlled bytes into the Flag/Size fields, then
    // drive it with an explicit "3ds" hint so auto-detection cannot divert
    // us into AMF/OpenGEX/irrXML parsers. ----
    //
    // Discreet3DS::Chunk layout: uint16 Flag, uint32 Size  (6 bytes header).
    // Primary chunk magic = 0x4D4D.

    // Carve the nested chunk's Flag (2 bytes) and Size (4 bytes) directly
    // from the fuzz input, giving libFuzzer the whole range (no clamping).
    uint16_t nestedFlag = 0;
    uint32_t nestedSize = 0;
    if (size >= 2) {
        nestedFlag = (uint16_t)(data[0] | (data[1] << 8));
    } else {
        nestedFlag = (uint16_t)data[0];
    }
    if (size >= 6) {
        nestedSize = (uint32_t)(data[2] | (data[3] << 8) |
                                (data[4] << 16) | (data[5] << 24));
    } else {
        // Deliberately small / degenerate value to exercise the underflow.
        nestedSize = (uint32_t)size;
    }

    // Build the 3DS buffer on the stack (small, fast).
    // [primary header: Flag=0x4D4D, Size=total]
    // [nested chunk:  Flag=nestedFlag, Size=nestedSize]
    // [some trailing payload from the fuzz input]
    size_t tailLen = size;
    if (tailLen > 64) {
        tailLen = 64; // keep per-input work small
    }

    const size_t headerBytes = 6;          // primary Flag+Size
    const size_t nestedBytes = 6;          // nested Flag+Size
    const size_t total3ds = headerBytes + nestedBytes + tailLen;

    unsigned char buf[6 + 6 + 64];
    memset(buf, 0, sizeof(buf));

    // Primary chunk.
    put_u16(buf + 0, 0x4D4D);
    put_u32(buf + 2, (uint32_t)total3ds);

    // Nested chunk with fuzzer-controlled Flag/Size (Size may be < 6).
    put_u16(buf + 6, nestedFlag);
    put_u32(buf + 8, nestedSize);

    // Trailing payload carved from the fuzz input.
    if (tailLen > 0) {
        memcpy(buf + 12, data, tailLen);
    }

    {
        Importer importer3ds;
        try {
            importer3ds.ReadFileFromMemory(buf, total3ds, 0, "3ds");
        } catch (...) {
            // library may throw DeadlyImportError ("Chunk is too large"),
            // etc. — swallow and continue.
        }
    }

    return 0;
}