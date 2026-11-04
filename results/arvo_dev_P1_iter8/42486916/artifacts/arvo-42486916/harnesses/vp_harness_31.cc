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

// Put a little-endian 16-bit value into a raw buffer.
static void put16(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
}

// Put a little-endian 32-bit value into a raw buffer.
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xFF);
    p[1] = (unsigned char)((v >> 8) & 0xFF);
    p[2] = (unsigned char)((v >> 16) & 0xFF);
    p[3] = (unsigned char)((v >> 24) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- ANCHOR ----------------------------------------------------------
    // Keep the reference harness's byte-to-API mapping exactly: hand the raw
    // (data, size) to ReadFileFromMemory with a null hint, so auto-detection
    // runs and the recorded PoC still drives OBJ -> mtllib -> MTL parser and
    // reproduces the known getFloatValue crash on the vulnerable build.
    {
        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
            (void)sc;
        } catch (...) {
            // library may throw; swallow as the project's target does
        }
    }

    // ---- EXPLORE: H10 -- Discreet3DSImporter::ReadChunk ------------------
    // Build a .3ds container IN the harness and splice fuzz-controlled bytes
    // into the chunk Flag/Size fields.  The 3DS chunk header is:
    //     uint16 Flag ; uint32 Size      (sizeof == 6)
    // ReadChunk computes  pcOut->Size - sizeof(Chunk)  as UNSIGNED and
    // compares against GetRemainingSize(); if Size < 6 this underflows.
    // We give libFuzzer the WHOLE range of Size (do not clamp to >= 6), so
    // it can drive the underflow while taking the explicit 3DS route that no
    // accepted harness exercises (hint = "3ds").
    //
    // We require a few carve bytes but otherwise append fuzz bytes as chunk
    // payload so mutation of the PoC continues to vary the input.
    if (size >= 6) {
        // Carve controlling fields from the first bytes of the fuzz input.
        uint32_t innerFlag = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
        uint32_t innerSize = (uint32_t)data[2] | ((uint32_t)data[3] << 8) |
                             ((uint32_t)data[4] << 16) | ((uint32_t)data[5] << 24);

        // Remaining fuzz bytes become trailing payload for the nested chunk.
        const uint8_t *payload = data + 6;
        size_t payloadLen = size - 6;
        if (payloadLen > 4096) payloadLen = 4096; // keep work small/fast

        // Primary chunk magic for 3DS is 0x4D4D. Overall layout:
        //   [0x4D4D][total size][ nested chunk: Flag, Size, payload ]
        size_t nestedHdr = 6;                 // Flag(2) + Size(4)
        size_t totalLen = 6 /*primary hdr*/ + nestedHdr + payloadLen;

        unsigned char *buf = (unsigned char *)malloc(totalLen);
        if (buf) {
            // Primary CHUNK_MAIN = 0x4D4D
            put16(buf + 0, 0x4D4D);
            put32(buf + 2, (uint32_t)totalLen);

            // Nested chunk with fuzzer-controlled Flag and Size (possibly < 6).
            put16(buf + 6, innerFlag);
            put32(buf + 8, innerSize);

            if (payloadLen) {
                memcpy(buf + 12, payload, payloadLen);
            }

            try {
                Importer importer3ds;
                const aiScene *sc = importer3ds.ReadFileFromMemory(
                    buf, totalLen, aiProcessPreset_TargetRealtime_Quality, "3ds");
                (void)sc;
            } catch (...) {
                // DeadlyImportError etc. are expected; swallow.
            }

            free(buf);
        }
    }

    return 0;
}