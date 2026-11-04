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

// 3DS chunk IDs (from the 3DS binary chunk format).
enum {
    CHUNK_MAIN        = 0x4D4D,
    CHUNK_OBJMESH     = 0x3D3D, // EDIT3DS
    CHUNK_VERSION     = 0x0002,
    CHUNK_OBJBLOCK    = 0x4000,
    CHUNK_TRIMESH     = 0x4100,
    CHUNK_VERTLIST    = 0x4110,
    CHUNK_FACELIST    = 0x4120,
    CHUNK_FACEMAT     = 0x4130,
    CHUNK_MAT_MATERIAL= 0xAFFF,
    CHUNK_MAT_MATNAME = 0xA000
};

namespace {

// Little-endian helpers appending into a byte vector.
void put_u16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
}
void put_u32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
    b.push_back((uint8_t)((v >> 16) & 0xFF));
    b.push_back((uint8_t)((v >> 24) & 0xFF));
}
void put_f32(std::vector<uint8_t> &b, float f) {
    uint32_t u;
    std::memcpy(&u, &f, 4);
    put_u32(b, u);
}
void put_cstr(std::vector<uint8_t> &b, const char *s) {
    while (*s) b.push_back((uint8_t)*s++);
    b.push_back(0);
}

// Write a chunk: id(2) + total-size(4) + body. Returns nothing;
// size is computed from body length.
void emit_chunk(std::vector<uint8_t> &out, uint16_t id,
                const std::vector<uint8_t> &body) {
    put_u16(out, id);
    put_u32(out, (uint32_t)(6 + body.size()));
    out.insert(out.end(), body.begin(), body.end());
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    static aiLogStream stream;
    if (!inited) {
        stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // Need a few control bytes to drive the shape; fall back to defaults otherwise.
    if (size < 4) return 0;

    // Carve controlling fields from the fuzz input. Give the fuzzer the full
    // range of the material count and the face-material indices so it can push
    // them out of bounds relative to the actual material list.
    size_t pos = 0;
    auto take = [&](size_t n) -> const uint8_t * {
        if (pos + n > size) return nullptr;
        const uint8_t *p = data + pos;
        pos += n;
        return p;
    };

    uint8_t c0 = data[0];
    uint8_t c1 = data[1];
    uint8_t c2 = data[2];
    uint8_t c3 = data[3];
    pos = 4;

    // Number of materials actually emitted (0..3): this governs mMaterials.size()
    // in the converted scene, which ReplaceDefaultMaterial compares against.
    unsigned int numMaterials = c0 % 4;

    // Number of vertices and faces (kept small, nonzero so a mesh is built).
    unsigned int numVerts = 3 + (c1 % 6);
    unsigned int numFaces = 1 + (c2 % 8);

    // ---- build vertex list body ----
    std::vector<uint8_t> vbody;
    put_u16(vbody, (uint16_t)numVerts);
    for (unsigned int v = 0; v < numVerts; ++v) {
        // coordinates from fuzz bytes if available, else deterministic.
        const uint8_t *fp;
        float x = 0.f, y = 0.f, z = 0.f;
        fp = take(3);
        if (fp) {
            x = (float)(int8_t)fp[0];
            y = (float)(int8_t)fp[1];
            z = (float)(int8_t)fp[2];
        } else {
            x = (float)v; y = (float)(v + 1); z = (float)(v + 2);
        }
        put_f32(vbody, x);
        put_f32(vbody, y);
        put_f32(vbody, z);
    }

    // ---- build face list body ----
    std::vector<uint8_t> fbody;
    put_u16(fbody, (uint16_t)numFaces);
    for (unsigned int f = 0; f < numFaces; ++f) {
        // Triangle indices into the vertex list. Keep them within the vertex
        // range so face creation succeeds and mFaceMaterials gets sized.
        uint16_t a = (uint16_t)(f % numVerts);
        uint16_t b = (uint16_t)((f + 1) % numVerts);
        uint16_t c = (uint16_t)((f + 2) % numVerts);
        put_u16(fbody, a);
        put_u16(fbody, b);
        put_u16(fbody, c);
        put_u16(fbody, 0); // face flags
    }

    // ---- face material assignments: THE controlling field ----
    // Emit a FACEMAT chunk referencing a material NAME, and assign some faces
    // to it. The key sibling-bug driver: give the fuzzer out-of-range material
    // indices via the number of materials vs. the number of named references.
    // We also directly emit a material-name reference that may not exist as a
    // real material, so the converter's per-face material index can exceed
    // mMaterials.size() -> ReplaceDefaultMaterial must clamp it.
    {
        // Reference a material name; whether a matching material chunk exists
        // is governed by numMaterials, so references can dangle.
        char refName[16];
        unsigned int refIdx = c3 % 8; // may exceed numMaterials deliberately
        std::snprintf(refName, sizeof(refName), "mat%u", refIdx);

        std::vector<uint8_t> fmbody;
        put_cstr(fmbody, refName);
        // Number of faces using this material (bounded by numFaces).
        uint16_t useCount = (uint16_t)numFaces;
        put_u16(fmbody, useCount);
        for (unsigned int f = 0; f < numFaces; ++f) {
            put_u16(fmbody, (uint16_t)f);
        }
        emit_chunk(fbody, CHUNK_FACEMAT, fmbody);
    }

    // ---- assemble the TRIMESH chunk ----
    std::vector<uint8_t> trimesh;
    emit_chunk(trimesh, CHUNK_VERTLIST, vbody);
    emit_chunk(trimesh, CHUNK_FACELIST, fbody);

    // ---- object block wraps the trimesh with a name ----
    std::vector<uint8_t> objblock;
    put_cstr(objblock, "obj");
    emit_chunk(objblock, CHUNK_TRIMESH, trimesh);

    // ---- EDIT3DS (object-mesh) body ----
    std::vector<uint8_t> edit;
    {
        std::vector<uint8_t> verbody;
        put_u32(verbody, 3); // mesh version
        emit_chunk(edit, CHUNK_VERSION, verbody);
    }

    // Emit materials; their COUNT vs the referenced index above decides whether
    // the per-face index lands out of range -> drives ReplaceDefaultMaterial.
    for (unsigned int m = 0; m < numMaterials; ++m) {
        char name[16];
        std::snprintf(name, sizeof(name), "mat%u", m);
        std::vector<uint8_t> matbody;
        {
            std::vector<uint8_t> nameBody;
            put_cstr(nameBody, name);
            emit_chunk(matbody, CHUNK_MAT_MATNAME, nameBody);
        }
        emit_chunk(edit, CHUNK_MAT_MATERIAL, matbody);
    }

    emit_chunk(edit, CHUNK_OBJBLOCK, objblock);

    // ---- MAIN chunk ----
    std::vector<uint8_t> main_body;
    {
        std::vector<uint8_t> verbody;
        put_u32(verbody, 3); // 3DS file version
        emit_chunk(main_body, CHUNK_VERSION, verbody);
    }
    emit_chunk(main_body, CHUNK_OBJMESH, edit);

    std::vector<uint8_t> file;
    emit_chunk(file, CHUNK_MAIN, main_body);

    // Drive the synthesized 3DS file through the public memory API with the 3ds
    // hint, so the Discreet3DSImporter runs and ReplaceDefaultMaterial sees
    // out-of-range face-material indices.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        file.data(), file.size(),
        aiProcess_ValidateDataStructure, "3ds");

    // Oracle: if import succeeded, every face material index in every mesh must
    // be within bounds of the final material array. ReplaceDefaultMaterial is
    // supposed to guarantee this (clamping overflowed indices to the default).
    // Any surviving out-of-range index means the "material present" invariant
    // was violated silently.
    if (sc != nullptr && sc->mMeshes != nullptr) {
        unsigned int numMat = sc->mNumMaterials;
        for (unsigned int mi = 0; mi < sc->mNumMeshes; ++mi) {
            const aiMesh *mesh = sc->mMeshes[mi];
            if (!mesh) continue;
            if (mesh->mMaterialIndex >= numMat && numMat != 0) {
                fprintf(stderr,
                    "[oracle:3ds-matidx] mesh %u material index %u >= material count %u\n",
                    mi, mesh->mMaterialIndex, numMat);
                std::abort();
            }
        }
    }

    return 0;
}