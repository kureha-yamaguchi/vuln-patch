#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H10: Discreet3DSImporter::ReadChunk
//
//   if (pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize())
//       throw DeadlyImportError("Chunk is too large");
//
// pcOut->Size is an unsigned 32-bit value read straight from the file. When
// Size < sizeof(Chunk) (==6), the subtraction underflows into a huge unsigned
// value, so the "too large" guard can be bypassed/misbehave and the loader
// trusts a bogus length. This is the same "trusted length from file" root
// cause as the OBJ/MTL iterator-past-end assumption, but in a sibling dialect
// reached through an entirely different public entry point (the .3ds loader).
//
// ROUTE: build a .3ds container in the harness (primary magic 0x4D4D) with a
// nested chunk whose Flag/Size bytes are fuzzer-controlled (Size deliberately
// NOT clamped to a safe value), and feed it to ReadFileFromMemory with the
// "3ds" hint so the library starts inside the 3DS dialect.
//
// We still PRESERVE the reference harness's byte-to-API mapping for the PoC:
// the raw (data,size) is passed, unmodified and un-prefixed, to
// ReadFileFromMemory with a NULL hint in a first pass, so the recorded OBJ PoC
// still drives the original OBJ path exactly as before. The 3DS exploration is
// a second, separate call that synthesizes its own container from the bytes.

static void initLib() {
    static bool done = false;
    if (!done) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        done = true;
    }
}

// little-endian writers
static void put_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}
static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    initLib();

    // ------------------------------------------------------------------
    // Pass 1: ANCHOR. Feed the raw PoC bytes to the API exactly like the
    // reference harness (same construction, NULL hint, whole buffer). This
    // keeps the recorded OBJ->MTL PoC a valid seed for this harness.
    // ------------------------------------------------------------------
    {
        try {
            Importer importer;
            importer.ReadFileFromMemory(data, size,
                aiProcessPreset_TargetRealtime_Quality, nullptr);
        } catch (...) {
            // library may throw; swallow and continue to exploration
        }
    }

    // ------------------------------------------------------------------
    // Pass 2: EXPLORE. Build a .3ds container whose nested-chunk Size field
    // is carved from the fuzz bytes (not clamped), driving
    // Discreet3DSImporter::ReadChunk with an attacker-controlled length.
    // ------------------------------------------------------------------
    if (size >= 2) {
        // Carve the controlling nested-chunk Size from the first fuzz bytes.
        // Give libFuzzer the full 32-bit range of the Size field.
        uint32_t nestedFlag = 0;
        uint32_t nestedSize = 0;
        if (size >= 2) nestedFlag = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
        if (size >= 6) {
            nestedSize = (uint32_t)data[2] |
                         ((uint32_t)data[3] << 8) |
                         ((uint32_t)data[4] << 16) |
                         ((uint32_t)data[5] << 24);
        } else {
            // fewer than 6 bytes available: pick a deliberately degenerate
            // Size below sizeof(Chunk) (==6) to drive the underflow directly.
            nestedSize = (size >= 3) ? (uint32_t)data[2] : 0;
        }

        // Remaining bytes become nested-chunk payload.
        const uint8_t *payload = (size > 6) ? (data + 6) : nullptr;
        size_t payloadLen = (size > 6) ? (size - 6) : 0;

        std::vector<uint8_t> buf;
        buf.reserve(payloadLen + 32);

        // Primary chunk: CHUNK_MAIN (0x4D4D). Size written below; patch after.
        // 3DS chunk header = u16 flag + u32 size (6 bytes).
        put_u16(buf, 0x4D4D);               // primary magic
        size_t primarySizePos = buf.size();
        put_u32(buf, 0);                    // placeholder for primary size

        // Nested chunk with fuzzer-controlled flag + size (NOT clamped).
        put_u16(buf, (uint16_t)nestedFlag);
        put_u32(buf, nestedSize);           // may be < 6 -> unsigned underflow

        // Append payload after the nested header.
        for (size_t i = 0; i < payloadLen; ++i) buf.push_back(payload[i]);

        // Patch primary chunk size to cover the whole buffer so the parser
        // enters the primary and reaches the nested ReadChunk.
        uint32_t primarySize = (uint32_t)buf.size();
        buf[primarySizePos + 0] = (uint8_t)(primarySize & 0xff);
        buf[primarySizePos + 1] = (uint8_t)((primarySize >> 8) & 0xff);
        buf[primarySizePos + 2] = (uint8_t)((primarySize >> 16) & 0xff);
        buf[primarySizePos + 3] = (uint8_t)((primarySize >> 24) & 0xff);

        try {
            Importer importer;
            importer.ReadFileFromMemory(buf.data(), buf.size(),
                aiProcessPreset_TargetRealtime_Quality, "3ds");
        } catch (...) {
            return 0;
        }
    }

    return 0;
}