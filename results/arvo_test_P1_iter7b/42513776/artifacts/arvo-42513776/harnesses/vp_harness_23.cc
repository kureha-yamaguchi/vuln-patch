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

// 3DS chunk IDs (from Discreet3DS enum, well-known public values)
enum {
    CHUNK_MAIN     = 0x4D4D,
    CHUNK_OBJMESH  = 0x3D3D,
    CHUNK_OBJBLOCK = 0x4000
};

// little-endian helpers appending into a byte vector
static void put16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
    v.push_back((uint8_t)((x >> 16) & 0xFF));
    v.push_back((uint8_t)((x >> 24) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Route H8: build a 3DS binary container that nests
    //   MAIN -> OBJMESH -> OBJBLOCK
    // and splice the fuzz bytes into the OBJBLOCK name field. The 3DS object
    // chunk parser scans `while (stream->GetI1()) ++cnt;` over the name,
    // trusting a NUL terminator exists before end-of-data. By letting the
    // name run to EOF without a 0 byte (fuzzer-owned), we exercise the same
    // "unbounded string scan trusting an absent terminator" assumption the
    // MD5 header overrun stems from, but in a different format/loader.

    if (size < 1) {
        return 0;
    }

    // Name payload = the whole fuzz input. Fuzzer owns every byte, including
    // whether/where a 0 byte appears. We deliberately do NOT append a NUL.
    const uint8_t *namePayload = data;
    size_t nameLen = size;

    // Cap payload to keep per-input work small and container sizes sane.
    if (nameLen > 4096) {
        nameLen = 4096;
    }

    // --- Build innermost chunk: OBJBLOCK ---
    // Chunk layout: uint16 flag, uint32 size (size counts header + body).
    std::vector<uint8_t> objblock;
    put16(objblock, CHUNK_OBJBLOCK);
    uint32_t objblockSize = 6u + (uint32_t)nameLen;
    put32(objblock, objblockSize);
    objblock.insert(objblock.end(), namePayload, namePayload + nameLen);

    // --- Wrap in OBJMESH (0x3D3D) ---
    std::vector<uint8_t> objmesh;
    put16(objmesh, CHUNK_OBJMESH);
    uint32_t objmeshSize = 6u + (uint32_t)objblock.size();
    put32(objmesh, objmeshSize);
    objmesh.insert(objmesh.end(), objblock.begin(), objblock.end());

    // --- Wrap in MAIN (0x4D4D) ---
    std::vector<uint8_t> file;
    put16(file, CHUNK_MAIN);
    uint32_t mainSize = 6u + (uint32_t)objmesh.size();
    put32(file, mainSize);
    file.insert(file.end(), objmesh.begin(), objmesh.end());

    // Drive the real public API with the 3ds hint so the 3DS importer is
    // selected directly. Use NO post-processing flags: this avoids the
    // unrelated RemoveRedundantMatsProcess assertion in post-processing and
    // keeps the crash stack inside the loader region under analysis.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        file.data(), file.size(), 0u, "3ds");
    (void)sc;

    return 0;
}