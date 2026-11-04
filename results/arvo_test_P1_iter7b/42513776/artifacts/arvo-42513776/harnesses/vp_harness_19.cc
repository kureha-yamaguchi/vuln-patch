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
// Root cause under test: a length field (Chunk.Size) read from the file is
// trusted and used in the expression `pcOut->Size - sizeof(Chunk)`. For a
// Size smaller than sizeof(Chunk) (==6) the unsigned subtraction underflows
// to a huge value, and the subsequent "remaining size" bounds comparison is
// bypassed / mis-evaluated -- the same "length/terminator taken from the
// file without a lower-bound check" assumption as the MD5 header scanner.
//
// Route: ReadFileFromMemory(data,size,...,"3ds") -> 3DS InternReadFile ->
//        ReadChunk with a tiny, fuzzer-controlled chunk Size.
//
// We build a minimal 3DS container in the harness so the fuzzer starts inside
// the 3DS dialect: a top-level chunk header whose Flag is the 3DS primary id
// (0x4D4D) and whose Size field is carved directly from the fuzz bytes (NOT
// clamped), followed by the remaining fuzz bytes as chunk payload.
//
// The anchor PoC (an MD5Version file with hint=nullptr) is still exercised
// first through a secondary call so this harness remains a valid route for
// the seeded PoC while opening the new 3DS route.

static void runOnce(const uint8_t *buf, size_t len, const char *hint) {
    // Avoid heavy post-processing stages (RemoveRedundantMaterials / OBJ etc.)
    // that produce unrelated crashes; use flags==0 so only the importer parse
    // runs, keeping the crash signal inside the target region.
    Importer importer;
    importer.ReadFileFromMemory(buf, len, 0, hint);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- New route: drive the 3DS binary dialect (H7) ----
    //
    // 3DS chunk header layout (little-endian):
    //   uint16 Flag    (chunk id)
    //   uint32 Size    (total chunk size, header included)
    //
    // We fix Flag = 0x4D4D (M4D4D -> CHUNK_MAIN primary chunk), so the loader
    // enters ReadChunk, and we hand the fuzzer full control of Size (bytes
    // 0..3 of the input) plus the payload (the rest). Size is deliberately
    // left unclamped so the fuzzer can drive it below sizeof(Chunk)=6 and
    // trigger the unsigned underflow in `Size - sizeof(Chunk)`.
    {
        // 6-byte header + remaining fuzz bytes as payload.
        size_t payloadLen = size;
        size_t total = 6 + payloadLen;
        uint8_t *c = (uint8_t *)malloc(total);
        if (c) {
            // Flag = 0x4D4D (CHUNK_MAIN), little-endian.
            c[0] = 0x4D;
            c[1] = 0x4D;

            // Size: carve from the first up-to-4 fuzz bytes (unclamped).
            uint32_t chunkSize = 0;
            size_t nsz = size < 4 ? size : 4;
            for (size_t i = 0; i < nsz; ++i) {
                chunkSize |= (uint32_t)data[i] << (8 * i);
            }
            c[2] = (uint8_t)(chunkSize & 0xFF);
            c[3] = (uint8_t)((chunkSize >> 8) & 0xFF);
            c[4] = (uint8_t)((chunkSize >> 16) & 0xFF);
            c[5] = (uint8_t)((chunkSize >> 24) & 0xFF);

            // Payload: the full fuzz input, so nested sub-chunks inherit
            // fuzzer-controlled Size fields too.
            memcpy(c + 6, data, payloadLen);

            runOnce(c, total, "3ds");
            free(c);
        }
    }

    // ---- Anchor: keep the reference harness's byte-to-API mapping intact ----
    //
    // Feed (data, size) verbatim with a nullptr hint, exactly as the reference
    // harness does, so the seeded MD5 PoC still reaches the MD5 parser path.
    // flags==0 keeps post-processing out of the way.
    runOnce(data, size, nullptr);

    return 0;
}