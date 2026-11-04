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

// This harness targets H7: Discreet3DSImporter::ParseObjectChunk.
// Route-in: Importer::ReadFileFromMemory(data,size,0,"3ds").
// We synthesise a valid-looking 3DS binary container around the fuzz
// bytes so the library takes the 3DS branch and starts parsing chunks.
// The controlling fields (chunk flags, chunk sizes, color/float payload)
// come straight from the fuzz input so the fuzzer can drive chunk order
// (AMBCOLOR / MASTER_SCALE before MAT_MATERIAL) and float/color bytes.
//
// 3DS chunk header layout (little-endian):
//   uint16 flag (chunk id)
//   uint32 length (bytes incl. the 6-byte header)
//
// Relevant chunk ids (Discreet3DS):
//   MAIN3DS        = 0x4D4D
//   EDIT3DS        = 0x3D3D
//   CHUNK_OBJBLOCK = 0x4000
//   CHUNK_MAT_MATERIAL = 0xAFFF
//   CHUNK_AMBCOLOR = 0x2100
//   CHUNK_MASTER_SCALE = 0x0100
//   CHUNK_BIT_MAP  = 0x1100
//
// We don't reproduce the OBJ/MTL nullptr path at all here; the whole point
// is to open the 3DS material/chunk route into the same "read float/color
// into material state that may be unset" region.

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

// Patch a 4-byte length field at offset `at` in v.
void patch_u32(std::vector<uint8_t> &v, size_t at, uint32_t x) {
    v[at + 0] = (uint8_t)(x & 0xff);
    v[at + 1] = (uint8_t)((x >> 8) & 0xff);
    v[at + 2] = (uint8_t)((x >> 16) & 0xff);
    v[at + 3] = (uint8_t)((x >> 24) & 0xff);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    if (size < 8) {
        return 0;
    }

    // Carve a few control bytes out of the front of the input. Give the
    // fuzzer full range over chunk ids and ordering, so it can arrange
    // AMBCOLOR/MASTER_SCALE before MAT_MATERIAL and vary color-chunk flags.
    uint8_t ctrl0 = data[0];
    uint8_t ctrl1 = data[1];

    // Choose which "property" chunk comes first, driven by fuzz bytes.
    // These are all real Discreet3DS chunk ids handled by ParseObjectChunk.
    static const uint16_t propChunks[] = {
        0x2100, // CHUNK_AMBCOLOR
        0x0100, // CHUNK_MASTER_SCALE
        0x1100, // CHUNK_BIT_MAP
        0xAFFF, // CHUNK_MAT_MATERIAL
    };
    uint16_t firstChunk  = propChunks[ctrl0 & 0x03];
    uint16_t secondChunk = propChunks[ctrl1 & 0x03];

    // The remaining bytes become the raw chunk payloads: color float bytes,
    // master scale float bytes, nested material sub-chunks, etc. The fuzzer
    // owns every byte of these payloads.
    const uint8_t *payload = data + 2;
    size_t payloadSize = size - 2;

    // Split the payload between the two inner chunks.
    size_t split = payloadSize / 2;
    size_t p0len = split;
    size_t p1len = payloadSize - split;

    std::vector<uint8_t> buf;
    buf.reserve(payloadSize + 64);

    // --- MAIN3DS header (length patched later) ---
    put_u16(buf, 0x4D4D);        // MAIN3DS
    size_t mainLenAt = buf.size();
    put_u32(buf, 0);             // placeholder

    // --- EDIT3DS header (length patched later) ---
    put_u16(buf, 0x3D3D);        // EDIT3DS
    size_t editLenAt = buf.size();
    put_u32(buf, 0);             // placeholder

    // --- First property chunk (header + fuzz payload) ---
    put_u16(buf, firstChunk);
    size_t c0LenAt = buf.size();
    put_u32(buf, 0);             // placeholder
    for (size_t i = 0; i < p0len; ++i) {
        buf.push_back(payload[i]);
    }
    uint32_t c0Total = (uint32_t)(6 + p0len);
    patch_u32(buf, c0LenAt, c0Total);

    // --- Second property chunk (header + fuzz payload) ---
    put_u16(buf, secondChunk);
    size_t c1LenAt = buf.size();
    put_u32(buf, 0);             // placeholder
    for (size_t i = 0; i < p1len; ++i) {
        buf.push_back(payload[split + i]);
    }
    uint32_t c1Total = (uint32_t)(6 + p1len);
    patch_u32(buf, c1LenAt, c1Total);

    // Patch EDIT3DS length: covers its 6-byte header + the two inner chunks.
    uint32_t editTotal = (uint32_t)(6 + c0Total + c1Total);
    patch_u32(buf, editLenAt, editTotal);

    // Patch MAIN3DS length: covers its 6-byte header + the EDIT3DS chunk.
    uint32_t mainTotal = (uint32_t)(6 + editTotal);
    patch_u32(buf, mainLenAt, mainTotal);

    // Drive the synthesised 3DS container through the public memory API,
    // hinting the loader toward the 3DS dialect so ParseObjectChunk runs.
    Assimp::Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality, "3ds");
    (void)sc;

    return 0;
}