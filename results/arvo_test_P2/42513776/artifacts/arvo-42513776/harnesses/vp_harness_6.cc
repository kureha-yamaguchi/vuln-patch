#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Reach the MD5 parser through a DIFFERENT public entry point than the
// reference harness: the C API aiImportFileFromMemoryWithProperties with an
// explicit "md5mesh" hint so InternReadFile's extension dispatch takes the
// single-file md5mesh branch (mCconfigNoAutoLoad path), and configure an
// importer property first via aiCreatePropertyStore / aiSetImportPropertyInteger.
//
// This drives the exact same fuzzed bytes into MD5Parser::ParseHeader /
// SkipSpacesAndLineEnd, but along the C-API route (aiImportFileFromMemory*)
// rather than the C++ Importer::ReadFileFromMemory route, and exercises
// property-store + no-auto-load configuration functions on the way in.

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDERR, nullptr);
    aiAttachLogStream(&stream);

    // Build a property store and enable the no-auto-load MD5 behaviour so that
    // InternReadFile dispatches strictly on the provided hint/extension.
    aiPropertyStore *props = aiCreatePropertyStore();
    if (props) {
        // AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD -> "IMPORT_MD5_NO_ANIM_AUTOLOAD"
        aiSetImportPropertyInteger(props, "IMPORT_MD5_NO_ANIM_AUTOLOAD", 1);
    }

    // The hint is used as the pseudo file extension. Use "md5mesh" so the mesh
    // loader runs directly on our fuzzed buffer.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        "md5mesh",
        props);

    if (sc) {
        aiReleaseImport(sc);
    }

    // Second route variant: feed the same bytes with a different hint so the
    // dispatcher takes another branch (camera). This exercises a sibling
    // entry path into the MD5 importer with identical header-parsing code.
    const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        "md5anim",
        props);

    if (sc2) {
        aiReleaseImport(sc2);
    }

    if (props) {
        aiReleasePropertyStore(props);
    }

    aiDetachLogStream(&stream);
    return 0;
}