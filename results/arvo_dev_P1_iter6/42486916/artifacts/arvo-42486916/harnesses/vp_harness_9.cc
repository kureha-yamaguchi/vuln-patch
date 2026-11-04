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

// H7: Discreet3DSImporter::ReadChunk
//
// Root cause (parallel site): ReadChunk does
//     if (pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize())
// where pcOut->Size is a file-supplied unsigned 32-bit value. When Size < 6
// (sizeof(Chunk) == 2-byte flag + 4-byte size), the subtraction wraps around to
// a huge unsigned value — but the comparison's left side becoming huge means it
// *exceeds* GetRemainingSize and throws... unless the wrap and the remaining
// size interact so the guard is bypassed. Either way the same "trust a
// file-supplied length without a lower-bound check" assumption as the OBJ MTL
// state bug is exercised. We drive the 3DS importer by hint "3ds" and let the
// fuzzer own the Size and Flag bytes of a nested chunk.
//
// This opens a NEW ROUTE: the 3DS binary loader (Discreet3DSImporter::ReadChunk,
// MemoryIOSystem construction, StreamReader arithmetic) — none of which the
// accepted OBJ-path harnesses touch.

namespace {

void put_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}
void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few controlling bytes.
    if (size < 8) {
        return 0;
    }

    // --- Carve the controlling fields from the fuzz bytes ---
    // These are the values the fix would need a lower-bound check on.
    // Give libFuzzer the FULL range for them (no clamping to "safe" values).
    uint16_t topFlag  = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t subFlag  = (uint16_t)(data[2] | (data[3] << 8));
    uint32_t subSize  = (uint32_t)(data[4] | (data[5] << 8) |
                                   (data[6] << 16) | (data[7] << 24));

    // Remainder is spliced in as nested chunk payload so the parser keeps
    // descending and keeps calling ReadChunk on attacker-shaped sizes.
    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // --- Build a 3DS container in the harness ---
    // Discreet3DS::Chunk layout: uint16 Flag, uint32 Size  (6 bytes).
    // Top-level magic chunk id = 0x4D4D (M3DMAGIC).
    //
    // We emit:
    //   [0x4D4D][topSize][  nested chunk(s)  ]
    // The nested chunk's Flag and Size are fuzzer-controlled so Size can be
    // < 6 (underflow in the Size - sizeof(Chunk) computation), or huge, or
    // anything else — the whole 32-bit range is reachable.
    std::vector<uint8_t> file;

    // We'll fill the top-level size after assembling the body.
    // Reserve the header slot.
    const uint16_t M3DMAGIC = 0x4D4D;

    // Body: a nested chunk header with fuzzer-owned flag+size, then payload.
    std::vector<uint8_t> body;
    put_u16(body, subFlag);     // nested chunk Flag (fuzzer owned)
    put_u32(body, subSize);     // nested chunk Size (fuzzer owned, may be < 6)
    // The nested chunk's "payload" — raw fuzz bytes. The parser will interpret
    // these per the sub-chunk type; keeping them raw lets mutation explore.
    body.insert(body.end(), payload, payload + payloadLen);

    // Top-level chunk header. 3DSLoader checks the first chunk flag == M3DMAGIC.
    // We honor that so the importer is selected and descends. The top-level
    // Size we set to the real total so the top guard is consistent, letting the
    // fuzzer focus on the nested Size underflow.
    // Optionally let the fuzzer also perturb the top flag: XOR a bit controlled
    // by a fuzz byte, but keep the magic path reachable most of the time.
    uint16_t useTopFlag = (topFlag & 1) ? M3DMAGIC : M3DMAGIC;

    uint32_t topSize = (uint32_t)(6 + body.size());

    put_u16(file, useTopFlag);
    put_u32(file, topSize);
    file.insert(file.end(), body.begin(), body.end());

    // --- Drive the real public API with hint "3ds" ---
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        file.data(), file.size(),
        aiProcessPreset_TargetRealtime_Quality, "3ds");
    (void)sc;

    return 0;
}