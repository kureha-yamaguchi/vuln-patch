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

// --- 3DS chunk IDs (from the 3DS format spec, as used by the Assimp loader) ---
static const uint16_t CHUNK_MAIN       = 0x4D4D;
static const uint16_t CHUNK_OBJMESH    = 0x3D3D; // EDIT3DS
static const uint16_t CHUNK_VERSION    = 0x0002;
static const uint16_t CHUNK_OBJBLOCK   = 0x4000; // named object
static const uint16_t CHUNK_TRIMESH    = 0x4100; // triangular mesh
static const uint16_t CHUNK_VERTLIST   = 0x4110;
static const uint16_t CHUNK_FACELIST   = 0x4120;
static const uint16_t CHUNK_FACEMAT    = 0x4130; // faces using a material

// Helpers to append little-endian values into a byte buffer.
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
    uint32_t u;
    std::memcpy(&u, &f, 4);
    put32(b, u);
}

// Build a chunk given id and an already-built payload; writes
// [id:2][total_len:4][payload...]. total_len includes the 6-byte header.
static std::vector<uint8_t> chunk(uint16_t id, const std::vector<uint8_t> &payload) {
    std::vector<uint8_t> out;
    put16(out, id);
    put32(out, (uint32_t)(payload.size() + 6));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --------------------------------------------------------------------
    // ANCHOR: keep the reference harness's byte-to-API mapping intact so the
    // recorded OBJ PoC still reaches the ObjFileMtlImporter::getFloatValue
    // crash. We feed (data, size) verbatim with the same nullptr hint first.
    // --------------------------------------------------------------------
    {
        Importer anchorImporter;
        anchorImporter.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    // --------------------------------------------------------------------
    // EXPLORE (H6): build a minimal, well-formed 3DS chunk tree and splice
    // fuzz-controlled face-material indices so Discreet3DSImporter::
    // ReplaceDefaultMaterial runs over out-of-range indices. The outer
    // MAIN3DS/EDIT3DS headers are fixed scaffold; the fuzzer owns the
    // material index values and face count.
    // --------------------------------------------------------------------

    // Carve controlling fields from the fuzz input.
    // numFaces: how many faces, each with a material index.
    // We want the fuzzer to drive the per-face material indices freely
    // (including values >= mMaterials.size()).
    size_t off = 0;
    auto take8 = [&](uint8_t def) -> uint8_t {
        if (off < size) return data[off++];
        return def;
    };
    auto take16 = [&](uint16_t def) -> uint16_t {
        uint16_t v = 0;
        if (off + 1 < size) { v = (uint16_t)(data[off] | (data[off + 1] << 8)); off += 2; return v; }
        return def;
    };

    uint16_t numVerts = (uint16_t)(1 + (take8(3) % 8)); // 1..8 vertices
    uint16_t numFaces = (uint16_t)(1 + (take8(2) % 8)); // 1..8 faces

    // --- VERTLIST chunk payload ---
    std::vector<uint8_t> vertPayload;
    put16(vertPayload, numVerts);
    for (uint16_t i = 0; i < numVerts; ++i) {
        putf(vertPayload, (float)i);
        putf(vertPayload, (float)(i * 2));
        putf(vertPayload, (float)(i * 3));
    }
    std::vector<uint8_t> vertChunk = chunk(CHUNK_VERTLIST, vertPayload);

    // --- FACELIST chunk payload: face indices + nested FACEMAT subchunk ---
    std::vector<uint8_t> facePayload;
    put16(facePayload, numFaces);
    for (uint16_t i = 0; i < numFaces; ++i) {
        // Each face references three vertex indices (mod numVerts for validity)
        put16(facePayload, (uint16_t)(i % numVerts));
        put16(facePayload, (uint16_t)((i + 1) % numVerts));
        put16(facePayload, (uint16_t)((i + 2) % numVerts));
        put16(facePayload, 0); // face flags
    }

    // Nested FACEMAT subchunk: a material name followed by face-index list.
    // The material name does NOT correspond to any defined material, and the
    // per-face material indices are fuzzer-controlled and may be out of range,
    // exercising the ">= mMaterials.size()" branch in ReplaceDefaultMaterial.
    {
        std::vector<uint8_t> matPayload;
        // ASCIIZ material name (nonexistent material).
        const char *mname = "nomat";
        for (const char *p = mname; *p; ++p) matPayload.push_back((uint8_t)*p);
        matPayload.push_back(0);

        // Number of faces using this material.
        uint16_t matFaceCount = (uint16_t)(1 + (take8(1) % numFaces));
        put16(matPayload, matFaceCount);
        for (uint16_t i = 0; i < matFaceCount; ++i) {
            // Face reference index (keep within numFaces so the loader stores it).
            put16(matPayload, (uint16_t)(take16((uint16_t)i) % numFaces));
        }
        std::vector<uint8_t> facematChunk = chunk(CHUNK_FACEMAT, matPayload);
        // FACEMAT is a subchunk nested after the face index data within FACELIST.
        facePayload.insert(facePayload.end(), facematChunk.begin(), facematChunk.end());
    }
    std::vector<uint8_t> faceChunk = chunk(CHUNK_FACELIST, facePayload);

    // --- TRIMESH chunk: contains VERTLIST + FACELIST ---
    std::vector<uint8_t> triPayload;
    triPayload.insert(triPayload.end(), vertChunk.begin(), vertChunk.end());
    triPayload.insert(triPayload.end(), faceChunk.begin(), faceChunk.end());
    std::vector<uint8_t> triChunk = chunk(CHUNK_TRIMESH, triPayload);

    // --- OBJBLOCK chunk: ASCIIZ object name + TRIMESH ---
    std::vector<uint8_t> objPayload;
    const char *oname = "obj";
    for (const char *p = oname; *p; ++p) objPayload.push_back((uint8_t)*p);
    objPayload.push_back(0);
    objPayload.insert(objPayload.end(), triChunk.begin(), triChunk.end());
    std::vector<uint8_t> objChunk = chunk(CHUNK_OBJBLOCK, objPayload);

    // --- EDIT3DS chunk: VERSION + OBJBLOCK ---
    std::vector<uint8_t> editPayload;
    {
        std::vector<uint8_t> verPayload;
        put32(verPayload, 3); // 3DS version
        std::vector<uint8_t> verChunk = chunk(CHUNK_VERSION, verPayload);
        editPayload.insert(editPayload.end(), verChunk.begin(), verChunk.end());
    }
    // NOTE: deliberately NO MATERIAL chunk -> mScene->mMaterials stays empty,
    // so any face-material index is out of range, forcing the
    // ReplaceDefaultMaterial overflow/default-material path.
    editPayload.insert(editPayload.end(), objChunk.begin(), objChunk.end());
    std::vector<uint8_t> editChunk = chunk(CHUNK_OBJMESH, editPayload);

    // --- MAIN3DS chunk: VERSION + EDIT3DS ---
    std::vector<uint8_t> mainPayload;
    {
        std::vector<uint8_t> verPayload;
        put32(verPayload, 3);
        std::vector<uint8_t> verChunk = chunk(CHUNK_VERSION, verPayload);
        mainPayload.insert(mainPayload.end(), verChunk.begin(), verChunk.end());
    }
    mainPayload.insert(mainPayload.end(), editChunk.begin(), editChunk.end());
    std::vector<uint8_t> file3ds = chunk(CHUNK_MAIN, mainPayload);

    // Drive the synthesized 3DS container through the real public API, hinting
    // the 3DS loader explicitly so we enter Discreet3DSImporter.
    {
        Importer importer3ds;
        importer3ds.ReadFileFromMemory(
            file3ds.data(), file3ds.size(),
            aiProcessPreset_TargetRealtime_Quality, "3ds");
    }

    return 0;
}