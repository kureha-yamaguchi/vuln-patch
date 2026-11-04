#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Drive the ObjFileMtlImporter root-cause region through two distinct routes:
//   Route A: the C public entry aiImportFileFromMemoryWithProperties (uncovered),
//            with an ".obj" hint so the bytes flow through ObjFileParser::parseFile
//            -> getMaterialLib -> ObjFileMtlImporter::load -> getFloatValue, the
//            same unchecked-iterator advance that caused the reported SEGV.
//   Route B: the same bytes fed with a ".mtl" hint so the importer treats the
//            payload directly as a material library, reaching getFloatValue via a
//            different file-identification / entry path than the recorded PoC.
//
// Metamorphic oracle: importing identical bytes with the same hint twice must
// agree on whether a scene was produced; a correct, deterministic importer
// cannot succeed once and fail once on the same input.

static const aiScene *importWithHint(const uint8_t *data, size_t size,
                                     const char *hint) {
    // Use the C API form (aiImportFileFromMemoryWithProperties backs this),
    // keeping the PoC byte mapping intact: raw (data,size), no re-encoding.
    return aiImportFileFromMemory(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        hint);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- Route A: treat the payload as an OBJ (reaches getMaterialLib path) ----
    const aiScene *a1 = importWithHint(data, size, "obj");
    bool a1_ok = (a1 != nullptr);
    if (a1) {
        aiReleaseImport(a1);
    }

    // Metamorphic determinism check on the OBJ route.
    const aiScene *a2 = importWithHint(data, size, "obj");
    bool a2_ok = (a2 != nullptr);
    if (a2) {
        aiReleaseImport(a2);
    }

    if (a1_ok != a2_ok) {
        fprintf(stderr,
                "[oracle:obj-determinism] same bytes, same hint gave different "
                "success results (%d vs %d)\n",
                (int)a1_ok, (int)a2_ok);
        std::abort();
    }

    // ---- Route B: feed the SAME bytes directly as a material library (.mtl) ----
    // This drives ObjFileMtlImporter::load / getFloatValue via a different
    // file-type identification entry path than the mtllib indirection the PoC
    // uses, exercising the unchecked m_DataIt advances in load() on the raw
    // fuzzed buffer from a fresh angle.
    {
        Importer importer;
        const aiScene *b = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "mtl");
        // ReadFileFromMemory manages the scene lifetime internally; no release.
        (void)b;
    }

    aiDetachLogStream(&stream);
    return 0;
}