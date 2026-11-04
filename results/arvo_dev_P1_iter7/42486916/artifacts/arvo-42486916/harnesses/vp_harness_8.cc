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

// H5 route: drive the OBJ parser's own material path (parseFile 'u'/usemtl ->
// getMaterialDesc, and 'f'/'l'/'p' -> getFace / getMaterialIndex) with
// property-style and face lines that reference an undefined / not-yet-created
// material, before any newmtl exists.  This exercises the "no current material"
// assumption on the OBJ side rather than the MTL importer, and uses pFlags==0
// to avoid dragging the input through unrelated post-processing stages
// (RemoveRedundantMatsProcess etc.) that have their own defects.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a little room to carve fields; keep the PoC mapping intact for the
    // raw tail that we splice into the OBJ body.
    if (size < 4) {
        return 0;
    }

    // Carve a few control bytes the fuzzer owns, then use the remainder as the
    // raw payload that becomes material-name / face-index tokens.
    const uint8_t mode   = data[0];        // selects which OBJ-side shape we emit
    const uint8_t faceN  = data[1] & 0x07; // how many face indices to emit (0..7)
    // data[2], data[3] reserved as extra entropy for the fuzzer to mutate.

    const uint8_t *payload = data + 2;
    const size_t   plen    = size - 2;

    // Build an OBJ buffer in the harness: the fixed dialect header that makes
    // the library take the OBJ branch, then spliced fuzz bytes in the fields
    // that drive the OBJ-side material/face path.
    std::string obj;
    obj.reserve(plen + 128);

    // A couple of vertices so getFace has something to index into (but we
    // deliberately may emit out-of-range / undefined references).
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";

    // Turn the raw payload into a single-line material-name token. We keep the
    // bytes as-is except for newlines (which would end the directive) so the
    // fuzzer's mutations flow straight into getMaterialDesc's name handling.
    std::string nameTok;
    nameTok.reserve(plen);
    for (size_t i = 0; i < plen; ++i) {
        char c = (char)payload[i];
        if (c == '\n' || c == '\r' || c == '\0') {
            c = '_';
        }
        nameTok.push_back(c);
    }
    if (nameTok.empty()) {
        nameTok = "undef";
    }

    switch (mode & 0x03) {
    case 0: {
        // usemtl referencing a material that was never created/newmtl'd:
        // drives parseFile 'u' -> getMaterialDesc -> getMaterialIndex /
        // needsNewMesh with no prior material state.
        obj += "usemtl ";
        obj += nameTok;
        obj += "\n";
        obj += "f 1 2 3\n";
    } break;

    case 1: {
        // Face line(s) BEFORE any usemtl: material index resolution with the
        // default material only, plus fuzzer-owned index counts (may be
        // out-of-range).
        obj += "f";
        unsigned n = faceN + 1;
        for (unsigned i = 0; i < n; ++i) {
            // index derived from payload so the fuzzer can push it past the
            // vertex count.
            unsigned idx = (plen ? (unsigned)(uint8_t)payload[i % plen] : 1u);
            obj += " ";
            obj += std::to_string(idx);
        }
        obj += "\n";
        obj += "usemtl ";
        obj += nameTok;
        obj += "\n";
    } break;

    case 2: {
        // Multiple usemtl switches referencing distinct undefined names,
        // interleaved with faces: exercises repeated getMaterialDesc and
        // mesh/material-index churn without any newmtl.
        obj += "usemtl ";
        obj += nameTok;
        obj += "\n";
        obj += "g grp\n";
        obj += "f 1 2 3\n";
        obj += "usemtl ";
        obj += nameTok;
        obj += "A\n";
        obj += "l 1 2\n";
    } break;

    default: {
        // mtllib that points at a *different* (nonexistent) name so the
        // fallback <objname-minus-3>mtl path in getMaterialLib runs, then an
        // OBJ-side usemtl/face. This drives getMaterialLib's open/fallback
        // logic without the self-referential magic name.
        obj += "mtllib ";
        obj += nameTok;
        obj += ".ZZZ\n";
        obj += "usemtl ";
        obj += nameTok;
        obj += "\n";
        obj += "p 1\n";
    } break;
    }

    // Run twice with pFlags==0 (no post-processing — keeps us out of the
    // unrelated RemoveRedundantMatsProcess defect) to check determinism of the
    // OBJ parser's material-state handling as a metamorphic oracle.
    Importer imp1;
    const aiScene *s1 = imp1.ReadFileFromMemory(
        obj.data(), obj.size(), 0, "obj");

    Importer imp2;
    const aiScene *s2 = imp2.ReadFileFromMemory(
        obj.data(), obj.size(), 0, "obj");

    // Metamorphic oracle: parsing identical bytes twice must agree on whether a
    // scene was produced and on the material/mesh counts. Any correct
    // implementation is deterministic here; a divergence signals state leaking
    // across the undefined-material path.
    if ((s1 == nullptr) != (s2 == nullptr)) {
        fprintf(stderr,
            "[oracle:obj-determinism] scene-null mismatch across identical parses\n");
        std::abort();
    }
    if (s1 != nullptr && s2 != nullptr) {
        if (s1->mNumMaterials != s2->mNumMaterials) {
            fprintf(stderr,
                "[oracle:obj-material-count] %u vs %u materials for identical input\n",
                s1->mNumMaterials, s2->mNumMaterials);
            std::abort();
        }
        if (s1->mNumMeshes != s2->mNumMeshes) {
            fprintf(stderr,
                "[oracle:obj-mesh-count] %u vs %u meshes for identical input\n",
                s1->mNumMeshes, s2->mNumMeshes);
            std::abort();
        }
        // Material indices on meshes must stay within the material array:
        // any correct OBJ parser never emits a mesh with a dangling material
        // index. Catch a fix that suppresses a crash but leaves state corrupt.
        for (unsigned m = 0; m < s1->mNumMeshes; ++m) {
            const aiMesh *mesh = s1->mMeshes[m];
            if (mesh == nullptr) {
                continue;
            }
            if (mesh->mMaterialIndex >= s1->mNumMaterials) {
                fprintf(stderr,
                    "[oracle:obj-material-index] mesh %u refs material %u of %u\n",
                    m, mesh->mMaterialIndex, s1->mNumMaterials);
                std::abort();
            }
        }
    }

    return 0;
}