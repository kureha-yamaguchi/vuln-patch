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

// Append little-endian helpers over a raw malloc'd buffer.
static void put2(unsigned char *b, size_t &n, unsigned v) {
    b[n++] = (unsigned char)(v & 0xFF);
    b[n++] = (unsigned char)((v >> 8) & 0xFF);
}
static void put4(unsigned char *b, size_t &n, unsigned v) {
    b[n++] = (unsigned char)(v & 0xFF);
    b[n++] = (unsigned char)((v >> 8) & 0xFF);
    b[n++] = (unsigned char)((v >> 16) & 0xFF);
    b[n++] = (unsigned char)((v >> 24) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR: drive the recorded PoC into the OBJ/MTL region exactly
    // like the reference harness does: raw bytes, nullptr hint, same flags.
    {
        Importer importer;
        try {
            importer.ReadFileFromMemory(data, size,
                aiProcessPreset_TargetRealtime_Quality, nullptr);
        } catch (...) {
            // swallow: the OBJ path may throw; the crash of interest is a SEGV
        }
    }

    if (size < 2) {
        return 0;
    }

    // ---- EXPLORE: NEW ROUTE into Discreet3DSImporter::ReadChunk.
    // Build a minimal 3DS container whose nested chunk Flag/Size fields are
    // carved from the fuzz bytes. Size is given the full range (not clamped)
    // so values below sizeof(Chunk)=6 exercise the unsigned-underflow in
    //   pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize()
    //
    // We pass an explicit "3ds" hint so auto-detection cannot divert these
    // bytes into AMF/OpenGEX/XML parsers (the unrelated crash paths).

    // Carve controlled fields from the first bytes of the input.
    unsigned nestedFlag = (unsigned)data[0] | ((unsigned)data[1] << 8);
    unsigned nestedSize;
    if (size >= 6) {
        nestedSize = (unsigned)data[2] | ((unsigned)data[3] << 8) |
                     ((unsigned)data[4] << 16) | ((unsigned)data[5] << 24);
    } else {
        nestedSize = (unsigned)data[0]; // small / possibly < sizeof(Chunk)
    }

    // Remaining input becomes trailing chunk payload bytes.
    const uint8_t *tail = data + (size >= 6 ? 6 : 2);
    size_t tailLen = size - (size >= 6 ? 6 : 2);
    if (tailLen > 256) tailLen = 256; // keep per-input work small

    // Allocate a generous buffer for the synthesized 3DS file.
    size_t cap = 64 + tailLen;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf) return 0;
    size_t n = 0;

    // Primary chunk: CHUNK_MAIN = 0x4D4D
    put2(buf, n, 0x4D4D);
    // Primary chunk size: placeholder, patch after building body.
    size_t primarySizePos = n;
    put4(buf, n, 0);

    // Nested object-info chunk header with FUZZER-CONTROLLED Flag and Size.
    // 0x3D3D = CHUNK_OBJMESH is a well-known nested id; using the fuzzed
    // flag directly lets the fuzzer reach many chunk dispatch branches.
    put2(buf, n, (unsigned)(nestedFlag & 0xFFFF));
    put4(buf, n, nestedSize);

    // Splice remaining fuzz bytes as the nested chunk's body.
    for (size_t i = 0; i < tailLen && n < cap; ++i) {
        buf[n++] = tail[i];
    }

    // Patch the primary chunk size to the real total file length so the
    // outer read proceeds and ReadChunk is invoked on the nested header.
    {
        unsigned total = (unsigned)n;
        buf[primarySizePos + 0] = (unsigned char)(total & 0xFF);
        buf[primarySizePos + 1] = (unsigned char)((total >> 8) & 0xFF);
        buf[primarySizePos + 2] = (unsigned char)((total >> 16) & 0xFF);
        buf[primarySizePos + 3] = (unsigned char)((total >> 24) & 0xFF);
    }

    {
        Importer importer3ds;
        try {
            importer3ds.ReadFileFromMemory(buf, n, 0, "3ds");
        } catch (...) {
            // expected DeadlyImportError for malformed chunks
        }
    }

    free(buf);
    return 0;
}