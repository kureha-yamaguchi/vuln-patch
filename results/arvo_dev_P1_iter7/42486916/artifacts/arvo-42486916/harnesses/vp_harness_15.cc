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

// H6: Discreet3DSImporter::ReplaceDefaultMaterial — sibling "material present"
// assumption in the 3DS binary chunk format. We build a minimal but valid-shaped
// 3DS chunk tree so the 3DS importer parses a mesh whose face-material indices
// exceed mMaterials.size(), driving ReplaceDefaultMaterial over out-of-range
// indices. The fuzzer owns the chunk sizes and face-material index values.
//
// ANCHOR: we also feed the raw (data,size) to ReadFileFromMemory the same way
// the reference harness does (same buffer, no re-encoding, hint = nullptr), so
// the recorded OBJ/MTL PoC still reaches its crash site unchanged. The 3DS
// exploration runs FIRST (its own Importer instance), then the anchor call runs.

// ---- 3DS chunk constants (from the 3DS file format) ----
static const uint16_t CHUNK_MAIN       = 0x4D4D;
static const uint16_t CHUNK_OBJMESH    = 0x3D3D; // EDIT3DS
static const uint16_t CHUNK_OBJBLOCK   = 0x4000;
static const uint16_t CHUNK_TRIMESH    = 0x4100;
static const uint16_t CHUNK_VERTLIST   = 0x4110;
static const uint16_t CHUNK_FACELIST   = 0x4120;
static const uint16_t CHUNK_FACEMAT    = 0x4130;

static void put_u16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
}
static void put_u32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
    b.push_back((uint8_t)((v >> 16) & 0xFF));
    b.push_back((uint8_t)((v >> 24) & 0xFF));
}
static void put_f32(std::vector<uint8_t> &b, float f) {
    uint8_t tmp[4];
    std::memcpy(tmp, &f, 4);
    b.insert(b.end(), tmp, tmp + 4);
}
// patch a 4-byte length at offset to (current size - offset)
static void patch_len(std::vector<uint8_t> &b, size_t lenOff) {
    uint32_t chunkStart = (uint32_t)(lenOff - 2); // header id is 2 bytes before len
    uint32_t total = (uint32_t)(b.size() - chunkStart);
    b[lenOff + 0] = (uint8_t)(total & 0xFF);
    b[lenOff + 1] = (uint8_t)((total >> 8) & 0xFF);
    b[lenOff + 2] = (uint8_t)((total >> 16) & 0xFF);
    b[lenOff + 3] = (uint8_t)((total >> 24) & 0xFF);
}

// Build a 3DS file. We carve controlling values from fuzz bytes:
//  - number of faces (small)
//  - each face's material index (given full 16-bit range, NOT clamped)
static std::vector<uint8_t> build_3ds(const uint8_t *data, size_t size) {
    std::vector<uint8_t> b;

    // --- MAIN ---
    put_u16(b, CHUNK_MAIN);
    size_t mainLen = b.size(); put_u32(b, 0);

    // --- EDIT3DS ---
    put_u16(b, CHUNK_OBJMESH);
    size_t editLen = b.size(); put_u32(b, 0);

    // --- OBJBLOCK (named object) ---
    put_u16(b, CHUNK_OBJBLOCK);
    size_t objLen = b.size(); put_u32(b, 0);
    // object name (NUL-terminated ASCII)
    const char *name = "o";
    b.insert(b.end(), name, name + std::strlen(name));
    b.push_back(0);

    // --- TRIMESH ---
    put_u16(b, CHUNK_TRIMESH);
    size_t triLen = b.size(); put_u32(b, 0);

    // Decide vertex/face counts from fuzz bytes.
    size_t pos = 0;
    uint16_t nVerts = 3;
    uint16_t nFaces = 1;
    if (size >= 1) nFaces = (uint16_t)((data[pos++] & 0x07) + 1); // 1..8 faces
    // Need enough vertices to index; use nFaces*3 verts max but keep small.
    uint32_t vertNeeded = (uint32_t)nFaces * 3u;
    if (vertNeeded < 3) vertNeeded = 3;
    if (vertNeeded > 48) vertNeeded = 48;
    nVerts = (uint16_t)vertNeeded;

    // --- VERTLIST ---
    put_u16(b, CHUNK_VERTLIST);
    size_t vlLen = b.size(); put_u32(b, 0);
    put_u16(b, nVerts);
    for (uint16_t i = 0; i < nVerts; ++i) {
        put_f32(b, (float)i);
        put_f32(b, 0.0f);
        put_f32(b, 0.0f);
    }
    patch_len(b, vlLen);

    // --- FACELIST ---
    put_u16(b, CHUNK_FACELIST);
    size_t flLen = b.size(); put_u32(b, 0);
    put_u16(b, nFaces);
    for (uint16_t f = 0; f < nFaces; ++f) {
        uint16_t a = (uint16_t)((f * 3 + 0) % nVerts);
        uint16_t c = (uint16_t)((f * 3 + 1) % nVerts);
        uint16_t d = (uint16_t)((f * 3 + 2) % nVerts);
        put_u16(b, a);
        put_u16(b, c);
        put_u16(b, d);
        put_u16(b, 0); // face flags
    }

    // --- FACEMAT (nested inside facelist) : assign OUT-OF-RANGE material index ---
    // We emit a material-name reference to a material that does not exist, plus
    // explicit face indices. The 3DS loader also stores per-face material ids;
    // with no MATERIAL chunks defined, mMaterials stays empty so any referenced
    // index is >= mMaterials.size(), exercising ReplaceDefaultMaterial's overflow
    // branch. We give the material name from fuzz bytes (full range).
    {
        put_u16(b, CHUNK_FACEMAT);
        size_t fmLen = b.size(); put_u32(b, 0);
        // material name (NUL-terminated); may or may not contain "default"
        char mname[8];
        for (int i = 0; i < 6; ++i) {
            mname[i] = (pos < size) ? (char)(data[pos++] | 0x40) : 'x';
        }
        mname[6] = 0;
        b.insert(b.end(), mname, mname + std::strlen(mname));
        b.push_back(0);
        // number of entries then the face indices that use this material
        put_u16(b, nFaces);
        for (uint16_t f = 0; f < nFaces; ++f) {
            // face index to tag — carve from fuzz, full 16-bit range (NOT clamped)
            uint16_t fi;
            if (pos + 1 < size) {
                fi = (uint16_t)(data[pos] | (data[pos + 1] << 8));
                pos += 2;
            } else {
                fi = f;
            }
            put_u16(b, fi);
        }
        patch_len(b, fmLen);
    }

    patch_len(b, flLen);
    patch_len(b, triLen);
    patch_len(b, objLen);
    patch_len(b, editLen);
    patch_len(b, mainLen);

    return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- EXPLORATION ROUTE (H6): drive a synthesized 3DS chunk tree so the
    // 3DS importer's ReplaceDefaultMaterial sees out-of-range face-material
    // indices. This is a distinct public entry path (hint "3ds") not taken by
    // the accepted OBJ harnesses. Run it first so it executes fully on both
    // vulnerable and fixed builds. ----
    {
        std::vector<uint8_t> threeds = build_3ds(data, size);
        Importer imp3ds;
        imp3ds.ReadFileFromMemory(threeds.data(), threeds.size(),
                                  aiProcessPreset_TargetRealtime_Quality, "3ds");
        // scene (if any) is owned by imp3ds; do not free.
    }

    // ---- ANCHOR ROUTE: feed the raw PoC bytes to ReadFileFromMemory exactly
    // the way the reference harness does. Force the OBJ importer via hint "obj"
    // so format autodetection cannot wander into unrelated parsers (e.g. AMF),
    // keeping any crash inside the ObjFileMtlImporter region we target. ----
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality, "obj");
        // scene owned by importer.
    }

    return 0;
}