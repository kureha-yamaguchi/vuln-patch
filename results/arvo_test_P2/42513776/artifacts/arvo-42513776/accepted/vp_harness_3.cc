#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

// Route: same raw bytes as the reference harness (no re-encoding), but the
// MD5 importer is forced onto its single-part code paths via the
// IMPORT_MD5_NO_ANIM_AUTOLOAD property and explicit extension hints, so the
// MD5Parser header logic (ParseHeader -> SkipLine -> SkipSpacesAndLineEnd) is
// entered from LoadMD5AnimFile and LoadMD5CameraFile rather than only from
// LoadMD5MeshFile.

static void RunOne(const uint8_t *data, size_t size, const char *hint,
                   bool noAutoLoad, unsigned int flags) {
    Importer importer;
    // "IMPORT_MD5_NO_ANIM_AUTOLOAD" == AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD
    importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", noAutoLoad);
    const aiScene *sc = importer.ReadFileFromMemory(data, size, flags, hint);
    if (sc) {
        // touch the scene a bit so later stages get exercised
        if (sc->mRootNode) {
            (void)sc->mRootNode->mNumChildren;
        }
        importer.FreeScene();
    } else {
        (void)importer.GetErrorString();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (data == nullptr || dataSize == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // 1) MD5 animation-only route: InternReadFile -> LoadMD5AnimFile ->
    //    MD5Parser -> ParseHeader.
    RunOne(data, dataSize, "md5anim", true, aiProcess_ValidateDataStructure);

    // 2) MD5 camera route: InternReadFile -> LoadMD5CameraFile ->
    //    MD5Parser -> ParseHeader.
    RunOne(data, dataSize, "md5camera", false, aiProcess_ValidateDataStructure);

    // 3) MD5 mesh-only route with no anim autoload (single-part dispatch).
    RunOne(data, dataSize, "md5mesh", true, aiProcessPreset_TargetRealtime_Fast);

    // 4) Re-entrant use: one importer, multiple parts in sequence, reusing
    //    the same MD5Importer instance (exercises UnloadFileFromMemory/reuse).
    {
        Importer importer;
        importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", true);
        const aiScene *a = importer.ReadFileFromMemory(data, dataSize, 0, "md5anim");
        (void)a;
        const aiScene *b = importer.ReadFileFromMemory(data, dataSize, 0, "md5mesh");
        (void)b;
        const aiScene *c = importer.ReadFileFromMemory(data, dataSize, 0, "md5camera");
        (void)c;
    }

    // 5) Anchor: the reference mapping (signature-based detection, mesh+anim
    //    autoload).
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}