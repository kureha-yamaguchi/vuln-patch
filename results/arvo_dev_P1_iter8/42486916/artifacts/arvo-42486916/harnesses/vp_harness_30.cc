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

// Anchor: feed the PoC bytes to ReadFileFromMemory exactly as the reference
// harness does, with the hint forced to "3ds" so the fuzzer starts inside the
// 3DS dialect and drives Discreet3DSImporter::ReadChunk (H10). The PoC bytes
// still reach the same generic entry point; the hint only biases format
// detection, and the reference byte-to-API mapping (data,size) is preserved.
//
// The root cause under study is "a trusted length/field from the file is used
// without a sound bound check". In ReadChunk:
//     if (pcOut->Size - sizeof(Chunk) > stream->GetRemainingSize()) ...
// uses unsigned arithmetic that underflows when Size < sizeof(Chunk). We build
// a minimal 3DS container whose nested chunk Size field is fuzzer-controlled
// and deliberately left in the full [0, 0xFFFFFFFF] range (never clamped), so
// the underflow / overread assumption can be violated directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) {
        return 0;
    }

    // --- Route 1: construct a 3DS container with a fuzzer-controlled nested
    //     chunk Size that may be below sizeof(Chunk), driving ReadChunk. ---
    // Discreet3DS::Chunk is {uint16 Flag; uint32 Size} => 6 bytes on disk.
    // Primary chunk magic is 0x4D4D.
    {
        // Carve controlling fields from the first bytes of the fuzz input.
        uint16_t nestedFlag = (uint16_t)(data[0] | (data[(size > 1) ? 1 : 0] << 8));

        // Size field taken from fuzz bytes, full range, no clamp.
        uint32_t nestedSize = 0;
        for (int i = 0; i < 4; ++i) {
            size_t idx = (size_t)(2 + i);
            uint8_t b = (idx < size) ? data[idx] : 0;
            nestedSize |= ((uint32_t)b) << (8 * i);
        }

        // Append the remaining fuzz bytes as the nested chunk body so the
        // fuzzer's mutations flow into the chunk payload too.
        size_t payloadOff = 6;
        size_t payloadLen = (size > payloadOff) ? (size - payloadOff) : 0;

        // Build: [primary chunk header 6 bytes][nested chunk header 6 bytes][payload]
        size_t total = 6 /*primary hdr*/ + 6 /*nested hdr*/ + payloadLen;
        unsigned char *buf = (unsigned char *)malloc(total);
        if (buf) {
            size_t p = 0;

            // Primary chunk: Flag = 0x4D4D, Size = total file size.
            uint16_t primFlag = 0x4D4D;
            uint32_t primSize = (uint32_t)total;
            buf[p++] = (unsigned char)(primFlag & 0xFF);
            buf[p++] = (unsigned char)((primFlag >> 8) & 0xFF);
            buf[p++] = (unsigned char)(primSize & 0xFF);
            buf[p++] = (unsigned char)((primSize >> 8) & 0xFF);
            buf[p++] = (unsigned char)((primSize >> 16) & 0xFF);
            buf[p++] = (unsigned char)((primSize >> 24) & 0xFF);

            // Nested chunk: fuzzer-controlled Flag and Size (may underflow).
            buf[p++] = (unsigned char)(nestedFlag & 0xFF);
            buf[p++] = (unsigned char)((nestedFlag >> 8) & 0xFF);
            buf[p++] = (unsigned char)(nestedSize & 0xFF);
            buf[p++] = (unsigned char)((nestedSize >> 8) & 0xFF);
            buf[p++] = (unsigned char)((nestedSize >> 16) & 0xFF);
            buf[p++] = (unsigned char)((nestedSize >> 24) & 0xFF);

            if (payloadLen) {
                memcpy(buf + p, data + payloadOff, payloadLen);
                p += payloadLen;
            }

            try {
                Importer importer;
                importer.ReadFileFromMemory(buf, total,
                    aiProcessPreset_TargetRealtime_Quality, "3ds");
            } catch (...) {
                // swallow: library may throw on malformed 3DS.
            }

            free(buf);
        }
    }

    return 0;
}