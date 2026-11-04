#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H6: Discreet3DSImporter::ReplaceDefaultMaterial
//
// Root-cause sibling: a material loader (here the 3DS binary loader) assumes a
// material context / index relation holds. ReplaceDefaultMaterial iterates
// every face-material index and, when it is out of range (or 0xcdcdcdcd),
// rewrites it to the default material index -- possibly pushing a freshly
// created default material. We build a minimal but well-formed 3DS chunk tree
// so the loader runs over face-material indices that the fuzzer controls and
// can drive out of range, exercising the same "material present" assumption
// that the OBJ MTL path makes with m_pCurrentMaterial.
//
// We force the "3ds" hint so format autodetection cannot wander into AMF/XML
// or any other importer; the whole input is spliced into the 3DS container
// fields that matter (chunk sizes, face-material indices, material count).

// ---- 3DS chunk IDs ----------------------------------------------------------
static const uint16_t CHUNK_MAIN         = 0x4D4D;
static const uint16_t CHUNK_OBJMESH      = 0x3D3D; // EDIT3DS
static const uint16_t CHUNK_OBJBLOCK     = 0x4000; // named object
static const uint16_t CHUNK_TRIMESH      = 0x4100; // triangular mesh
static const uint16_t CHUNK_VERTLIST     = 0x4110; // vertex list
static const uint16_t CHUNK_FACELIST     = 0x4120; // face list
static const uint16_t CHUNK_FACEMAT      = 0x4130; // face material group
static const uint16_t CHUNK_MATERIAL     = 0xAFFF; // material block
static const uint16_t CHUNK_MATNAME      = 0xA000; // material name

// Little-endian emitters.
static void put16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
    b.push_back((uint8_t)((v >> 16) & 0xFF));
    b.push_back((uint8_t)((v >> 24) & 0xFF));
}
static void putf(std::vector<uint8_t> &b, float f) {
    uint8_t tmp[4];
    std::memcpy(tmp, &f, 4);
    for (int i = 0; i < 4; ++i) b.push_back(tmp[i]);
}

// Patch a 4-byte length field at offset off to (current_size - off).
static void patchLen(std::vector<uint8_t> &b, size_t lenFieldOff) {
    uint32_t len = (uint32_t)(b.size() - (lenFieldOff - 2));
    b[lenFieldOff + 0] = (uint8_t)(len & 0xFF);
    b[lenFieldOff + 1] = (uint8_t)((len >> 8) & 0xFF);
    b[lenFieldOff + 2] = (uint8_t)((len >> 16) & 0xFF);
    b[lenFieldOff + 3] = (uint8_t)((len >> 24) & 0xFF);
}

// Open a chunk header; returns offset of its length field (for patching).
static size_t openChunk(std::vector<uint8_t> &b, uint16_t id) {
    put16(b, id);
    size_t lenOff = b.size();
    put32(b, 0); // placeholder
    return lenOff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few bytes of entropy to shape the container.
    if (size < 8) return 0;

    // Carve controlling fields straight from the fuzz bytes. Do NOT clamp
    // them to safe values -- that is the whole point of this harness.
    size_t p = 0;
    auto take8 = [&]() -> uint8_t { return p < size ? data[p++] : 0; };
    auto take16 = [&]() -> uint16_t {
        uint16_t v = (uint16_t)take8();
        v |= (uint16_t)take8() << 8;
        return v;
    };

    // Number of materials actually declared in the file (0..3).
    uint32_t numMaterials = take8() % 4u;
    // Number of faces (bounded so we build fast, fuzzer still varies it).
    uint32_t numFaces = (uint32_t)(take8() % 6u) + 1u;
    // Number of face-material group entries.
    uint32_t numFaceMatEntries = (uint32_t)(take8() % 5u);

    std::vector<uint8_t> f;

    // ---- MAIN chunk ---------------------------------------------------------
    size_t mainLen = openChunk(f, CHUNK_MAIN);

    // ---- EDIT3DS ------------------------------------------------------------
    size_t editLen = openChunk(f, CHUNK_OBJMESH);

    // ---- Material blocks ----------------------------------------------------
    for (uint32_t m = 0; m < numMaterials; ++m) {
        size_t matLen = openChunk(f, CHUNK_MATERIAL);
        size_t nameLen = openChunk(f, CHUNK_MATNAME);
        // Material name; occasionally carve "default" so ReplaceDefaultMaterial
        // picks it up as a reuse candidate, driving the other branch.
        const char *nm = (take8() & 1) ? "default" : "mat";
        for (const char *c = nm; *c; ++c) f.push_back((uint8_t)*c);
        f.push_back(0);
        patchLen(f, nameLen);
        patchLen(f, matLen);
    }

    // ---- Object block -------------------------------------------------------
    size_t objLen = openChunk(f, CHUNK_OBJBLOCK);
    // Object name (NUL-terminated).
    f.push_back('o'); f.push_back(0);

    // ---- Triangular mesh ----------------------------------------------------
    size_t triLen = openChunk(f, CHUNK_TRIMESH);

    // ---- Vertex list --------------------------------------------------------
    // We need enough vertices so face indices are in range (faces reference
    // vertex 0 only, so a handful of vertices suffices).
    {
        size_t vlLen = openChunk(f, CHUNK_VERTLIST);
        uint16_t numVerts = 3;
        put16(f, numVerts);
        for (uint16_t v = 0; v < numVerts; ++v) {
            putf(f, 0.0f); putf(f, 0.0f); putf(f, 0.0f);
        }
        patchLen(f, vlLen);
    }

    // ---- Face list ----------------------------------------------------------
    {
        size_t flLen = openChunk(f, CHUNK_FACELIST);
        put16(f, (uint16_t)numFaces);
        for (uint32_t face = 0; face < numFaces; ++face) {
            // Indices into vertex list (keep in range: 0,1,2).
            put16(f, 0);
            put16(f, 1);
            put16(f, 2);
            put16(f, 0); // flags
        }

        // ---- Face-material subchunk(s): THE CONTROLLED FIELD ----------------
        // These supply per-face material indices. ReplaceDefaultMaterial
        // compares each against mScene->mMaterials.size(); we feed values the
        // fuzzer controls, deliberately allowing out-of-range indices.
        for (uint32_t e = 0; e < numFaceMatEntries; ++e) {
            size_t fmLen = openChunk(f, CHUNK_FACEMAT);
            // Material name of this group (NUL-terminated).
            f.push_back('m'); f.push_back(0);
            uint16_t nEntries = (uint16_t)(take8() % 5u);
            put16(f, nEntries);
            for (uint16_t k = 0; k < nEntries; ++k) {
                // Face index referenced by this material group -- carved raw.
                uint16_t fi = take16();
                put16(f, fi);
            }
            patchLen(f, fmLen);
        }

        patchLen(f, flLen);
    }

    patchLen(f, triLen);
    patchLen(f, objLen);
    patchLen(f, editLen);
    patchLen(f, mainLen);

    // ---- Drive the real API with an explicit "3ds" hint --------------------
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            f.data(), f.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "3ds");
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}