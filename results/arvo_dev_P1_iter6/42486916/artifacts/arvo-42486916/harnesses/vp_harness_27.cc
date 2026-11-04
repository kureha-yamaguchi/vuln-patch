#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

using namespace Assimp;

// Build an OBJ that drives the geometry path: vertices, then 'usemtl <name>'
// BEFORE any material is ever created (no mtllib, no newmtl), then faces.
// This exercises ObjFileParser::getMaterialDesc / downstream m_pCurrentMaterial
// state — the OBJ-side sibling of the MTL null-material assumption (H4).
static std::string buildObj(const uint8_t *data, size_t size) {
    // Carve a material name from the fuzz bytes (fuzzer owns it; unclamped).
    std::string matName;
    size_t nameLen = 0;
    if (size > 0) {
        nameLen = data[0] % 24; // 0..23
    }
    for (size_t i = 0; i < nameLen && (1 + i) < size; ++i) {
        char c = (char)data[1 + i];
        // keep it on one token-ish line; let it be weird but not a newline
        if (c == '\n' || c == '\r') c = '_';
        matName.push_back(c);
    }

    // Carve face indices from the fuzz bytes (unclamped: may point out of range,
    // may be zero/garbage — that is the point).
    size_t off = 1 + nameLen;
    auto grab = [&](size_t idx, int def) -> int {
        size_t p = off + idx;
        if (p < size) return (int)data[p];
        return def;
    };
    int fa = grab(0, 1);
    int fb = grab(1, 2);
    int fc = grab(2, 3);

    std::string obj;
    obj.reserve(256 + size);

    // Some vertices so geometry exists.
    obj += "v 0.0 0.0 0.0\n";
    obj += "v 1.0 0.0 0.0\n";
    obj += "v 0.0 1.0 0.0\n";
    obj += "v 1.0 1.0 0.0\n";

    // usemtl BEFORE any material created — this is the H4 trigger.
    obj += "usemtl ";
    obj += matName;
    obj += "\n";

    // Face lines referencing (possibly bogus) indices.
    char line[64];
    std::snprintf(line, sizeof(line), "f %d %d %d\n", fa, fb, fc);
    obj += line;

    // A second usemtl + face to re-enter the material-state path.
    obj += "usemtl ";
    obj += matName;
    obj += "2\n";
    std::snprintf(line, sizeof(line), "f %d %d %d\n", fb, fc, fa);
    obj += line;

    // Append the raw remaining fuzz bytes as extra OBJ content, so mutations
    // of the PoC flow straight into the parser (keeps PoC bytes meaningful:
    // a leading 'mtllib'/'d 6' pattern still reaches the MTL path too).
    if (off < size) {
        obj.append(reinterpret_cast<const char *>(data + off), size - off);
        obj += "\n";
    }

    return obj;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- Route A: anchor on the raw PoC bytes exactly like the reference
    //      harness, so the seeded PoC still reaches the region. But use the
    //      ".obj" hint via the C entry point aiImportFileFromMemoryWithProperties
    //      (a public entry point no accepted harness drives), opening a new route
    //      into ReadFileFromMemory -> the OBJ importer with an explicit hint.
    const aiScene *scRaw = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    // ---- Route B: synthesized OBJ that forces 'usemtl' before any material
    //      (H4). Drive it through the C++ Importer::ReadFileFromMemory.
    std::string obj = buildObj(data, size);
    const aiScene *scObj = nullptr;
    {
        Importer importer;
        scObj = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj");

        // ---- Metamorphic oracle: re-import the exact same synthesized OBJ
        //      bytes a second time. For any correct implementation the
        //      success/failure outcome of parsing identical bytes must agree.
        //      A fix that leaves nondeterministic material-state corruption
        //      (stale m_pCurrentMaterial across runs) could diverge here.
        Importer importer2;
        const aiScene *scObj2 = importer2.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj");

        bool ok1 = (scObj != nullptr);
        bool ok2 = (scObj2 != nullptr);
        if (ok1 != ok2) {
            fprintf(stderr,
                    "[oracle:obj-usemtl-determinism] identical OBJ bytes gave "
                    "different import outcomes (%d vs %d)\n",
                    (int)ok1, (int)ok2);
            std::abort();
        }

        // If both succeeded, mesh counts for identical input must match.
        if (ok1 && ok2) {
            if (scObj->mNumMeshes != scObj2->mNumMeshes) {
                fprintf(stderr,
                        "[oracle:obj-usemtl-meshcount] identical OBJ bytes gave "
                        "different mesh counts (%u vs %u)\n",
                        scObj->mNumMeshes, scObj2->mNumMeshes);
                std::abort();
            }
        }
        // importer/importer2 own scObj/scObj2; do not free.
    }

    if (scRaw) {
        aiReleaseImport(scRaw);
    }

    aiDetachLogStream(&stream);
    return 0;
}