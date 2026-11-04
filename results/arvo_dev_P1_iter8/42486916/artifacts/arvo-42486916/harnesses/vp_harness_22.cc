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

// H10: Discreet3DSImporter::ReadChunk — a sibling of the OBJ/MTL
// unchecked-length bug, in the 3DS binary dialect. ReadChunk trusts the
// Size field and computes  pcOut->Size - sizeof(Chunk)  with unsigned
// arithmetic; when Size < sizeof(Chunk) (6) this underflows to a huge
// value, and the bounds comparisons can be bypassed.
//
// This harness drives the SAME fuzz bytes through TWO routes:
//   1) the anchored route: ReadFileFromMemory(data,size, ..., nullptr)
//      exactly like the reference harness, so the recorded OBJ/MTL PoC
//      still reaches ObjFileMtlImporter::getFloatValue and crashes the
//      vulnerable build the usual way.
//   2) a NEW route: build a 3DS container in-harness (primary chunk
//      0x4D4D) whose nested chunk Flag/Size fields are carved from the
//      fuzz bytes, with Size driven to sub-header values, then hand it
//      to ReadFileFromMemory(..., "3ds") so the fuzzer starts inside the
//      3DS dialect and exercises Discreet3DSImporter::ReadChunk.

static void init_once() {
    static bool done = false;
    if (!done) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        done = true;
    }
}

static void put_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
}
static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
    v.push_back((uint8_t)((x >> 16) & 0xFF));
    v.push_back((uint8_t)((x >> 24) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    // ---- NEW ROUTE FIRST: 3DS dialect, drive ReadChunk with a bad Size ----
    // Carve the controlling fields explicitly from the fuzz bytes and give
    // libFuzzer the whole range (no clamping to "safe" header sizes).
    if (size >= 6) {
        uint16_t childFlag =
            (uint16_t)data[0] | ((uint16_t)data[1] << 8);
        uint32_t childSize =
            (uint32_t)data[2] | ((uint32_t)data[3] << 8) |
            ((uint32_t)data[4] << 16) | ((uint32_t)data[5] << 24);

        std::vector<uint8_t> tds;
        // Primary chunk header (0x4D4D). Size will be filled at the end.
        put_u16(tds, 0x4D4D);
        size_t primarySizePos = tds.size();
        put_u32(tds, 0); // placeholder

        // Nested M3D version chunk (0x0002) so the loader descends, then a
        // chunk whose Flag/Size are fuzzer-controlled with Size potentially
        // below sizeof(Chunk) == 6.
        put_u16(tds, 0x0002);
        put_u32(tds, 6 + 4);          // header(6) + 4 bytes of version
        put_u32(tds, 0x00000003);     // some version value

        // The attacker-controlled child chunk.
        put_u16(tds, childFlag);
        put_u32(tds, childSize);      // deliberately may be < 6 -> underflow

        // Append remaining fuzz bytes as the chunk payload so the stream
        // has content for the loader to walk.
        for (size_t i = 6; i < size; ++i) {
            tds.push_back(data[i]);
        }

        // Patch the primary chunk size to cover the whole buffer.
        uint32_t total = (uint32_t)tds.size();
        tds[primarySizePos + 0] = (uint8_t)(total & 0xFF);
        tds[primarySizePos + 1] = (uint8_t)((total >> 8) & 0xFF);
        tds[primarySizePos + 2] = (uint8_t)((total >> 16) & 0xFF);
        tds[primarySizePos + 3] = (uint8_t)((total >> 24) & 0xFF);

        try {
            Importer importer3ds;
            importer3ds.ReadFileFromMemory(
                tds.data(), tds.size(),
                aiProcessPreset_TargetRealtime_Quality, "3ds");
        } catch (...) {
            // swallow; project's parser may throw DeadlyImportError.
        }
    }

    // ---- ANCHOR ROUTE: identical byte-to-API mapping as the reference ----
    // Keeps the recorded OBJ/MTL PoC a valid first seed; drives it into
    // ObjFileMtlImporter::getFloatValue exactly as the reference harness.
    try {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    } catch (...) {
        return 0;
    }

    return 0;
}