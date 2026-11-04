#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>
#include <assimp/importerdesc.h>

// Public C API entry point that funnels into the same region via a DIFFERENT
// route than the reference harness (which uses Importer::ReadFileFromMemory).
// aiImportFileFromMemoryWithProperties -> ReadFileFromMemory -> ... ->
// ObjFileParser::getMaterialLib -> ObjFileMtlImporter::load -> getFloatValue
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Anchor: keep the exact bytes-to-API mapping the reference harness used
    // (raw (data,size) buffer, no hint, no length prefix, no re-encoding), so
    // the recorded PoC remains a valid seed for this path too.

    // --- Route 1: the C API entry point (distinct stack from the C++ Importer
    //     method used by the reference harness). This still reaches
    //     ObjFileMtlImporter::getFloatValue through getMaterialLib/load, but the
    //     frames above the fault differ (aiImportFileFromMemoryWithProperties
    //     -> Importer::ReadFileFromMemory). ---
    const aiScene *scene_c = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        /*pHint=*/nullptr,
        /*props=*/nullptr);
    bool ok_c = (scene_c != nullptr);
    if (scene_c) {
        aiReleaseImport(scene_c);
    }

    // --- Route 2: the same bytes through a fresh C++ Importer, identical
    //     mapping to the reference harness. ---
    bool ok_cpp;
    {
        Importer importer;
        const aiScene *scene_cpp = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        ok_cpp = (scene_cpp != nullptr);
        // Scene is owned by importer; destroyed at scope exit.
    }

    // --- Route 3: re-entrant reuse of a single Importer on the same bytes.
    //     This exercises repeated construction/teardown of ObjFileParser /
    //     ObjFileMtlImporter state (m_pModel, default material) on the same
    //     input — a different call order into the touched region. ---
    bool ok_reuse_1, ok_reuse_2;
    {
        Importer importer;
        const aiScene *s1 = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        ok_reuse_1 = (s1 != nullptr);
        // Immediately re-read with the SAME importer object (re-entrant).
        const aiScene *s2 = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        ok_reuse_2 = (s2 != nullptr);
    }

    // --- Metamorphic oracle ------------------------------------------------
    // Determinism: parsing the exact same byte stream through equivalent public
    // entry points, and through a reused importer, must yield the SAME
    // success/failure classification. Any correct implementation is a pure
    // function of its input bytes here (no external files: MemoryIOSystem backs
    // all of these, and the "mtllib" referenced in the PoC cannot be opened, so
    // behaviour must not depend on hidden/leaked parser state).
    //
    // A disagreement means parser state leaked across invocations or across the
    // C-vs-C++ entry points in a way that changed the outcome — a symptom of the
    // same unchecked-iterator / buffer-handling root cause corrupting shared
    // model state (m_pModel, default material, directory stack) rather than
    // failing cleanly. No sanitizer flags this.
    if (ok_c != ok_cpp) {
        fprintf(stderr,
                "[oracle:entrypoint-divergence] C-API ok=%d but C++ Importer "
                "ok=%d for identical bytes\n",
                (int)ok_c, (int)ok_cpp);
        std::abort();
    }
    if (ok_reuse_1 != ok_reuse_2) {
        fprintf(stderr,
                "[oracle:reentrant-divergence] first read ok=%d but reused "
                "importer read ok=%d for identical bytes\n",
                (int)ok_reuse_1, (int)ok_reuse_2);
        std::abort();
    }
    if (ok_cpp != ok_reuse_1) {
        fprintf(stderr,
                "[oracle:fresh-vs-reused-divergence] fresh importer ok=%d but "
                "first read of reuse-importer ok=%d for identical bytes\n",
                (int)ok_cpp, (int)ok_reuse_1);
        std::abort();
    }

    return 0;
}