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

// Drives the MD5 parser (MD5Parser::ParseHeader -> SkipSpacesAndLineEnd)
// through the MD5 importer's sibling entry modes selected by the memory
// file-name hint and the no-autoload option:
//   1) "md5camera"  -> MD5Importer::LoadMD5CameraFile -> MD5Parser
//   2) "md5anim" with IMPORT_MD5_NO_ANIM_AUTOLOAD -> LoadMD5AnimFile only
//   3) "md5mesh" with IMPORT_MD5_NO_ANIM_AUTOLOAD -> LoadMD5MeshFile only
//   4) generic (reference-harness style) import, autodetected format.
// The raw (data, size) is passed unchanged to every call, so the recorded
// PoC remains a valid seed.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (dataSize == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Route 1: MD5 camera file parsing (uncovered LoadMD5CameraFile path).
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize, 0, "md5camera");
        (void)sc;
    }

    // Route 2: MD5 animation only, auto-loading of companion files disabled.
    {
        Importer importer;
        importer.SetPropertyInteger("IMPORT_MD5_NO_ANIM_AUTOLOAD", 1);
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize, 0, "md5anim");
        (void)sc;
    }

    // Route 3: MD5 mesh only, auto-loading disabled, with post-processing.
    {
        Importer importer;
        importer.SetPropertyInteger("IMPORT_MD5_NO_ANIM_AUTOLOAD", 1);
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
            aiProcessPreset_TargetRealtime_Quality, "md5mesh");
        (void)sc;
    }

    // Route 4: generic import (reference mapping), reusing one importer
    // twice to exercise re-entrant use of the same importer instance.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
        importer.FreeScene();
        sc = importer.ReadFileFromMemory(data, dataSize, 0, nullptr);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}