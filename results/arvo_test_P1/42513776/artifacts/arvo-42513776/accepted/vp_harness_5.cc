#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Public C API property-store helpers (declared in cimport.h)
// aiCreatePropertyStore / aiReleasePropertyStore / aiSetImportPropertyInteger
// are part of the public import interface.

using namespace Assimp;

// Config key for "no auto load" of companion MD5 files. This is the public
// configuration string used by the MD5 importer; passing a non-empty hint
// combined with this forces InternReadFile down the single-file dispatch
// (md5anim / md5camera / md5mesh) rather than the default mesh+anim path.
#ifndef AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD
#define AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD "IMPORT_MD5_NO_ANIM_AUTOLOAD"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Choose which MD5 sub-parser route to drive the SAME bytes into.
    // All three construct an MD5::MD5Parser over the in-memory buffer and run
    // ParseHeader() -> SkipSpacesAndLineEnd() with no bound guard, so each is a
    // distinct loader frame above the unbounded parse (LoadMD5AnimFile /
    // LoadMD5CameraFile in particular are routes no accepted harness walked).
    const char *hints[3] = { "md5anim", "md5camera", "md5mesh" };
    const char *hint = hints[data[0] % 3u];

    // The parser reads the buffer verbatim; feed it the fuzz bytes unchanged
    // (same bytes-to-API mapping as the reference harness: raw (data,size),
    // no length prefix, no re-encoding). We skip only the first selector byte
    // so mutation can still explore all three routes while the PoC prefix
    // "MD5Version 10..." remains intact for the mesh route (selector 2).
    const uint8_t *payload = data;
    size_t payloadLen = size;

    // For the mesh route keep the full buffer (so the recorded PoC still
    // anchors). For anim/camera routes, also keep the full buffer so the same
    // header-parse overflow condition is exercised; the selector byte itself
    // is a legitimate leading byte of the MD5 content.
    (void)payload;
    (void)payloadLen;

    // Build a property store and request single-file (no auto-load) behaviour,
    // so the explicit hint's extension controls the dispatch in InternReadFile.
    aiPropertyStore *props = aiCreatePropertyStore();
    if (props) {
        aiSetImportPropertyInteger(props, AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD, 1);
    }

    // Route 1: explicit-hint import via the C property-store entry point.
    // This exercises LoadMD5AnimFile / LoadMD5CameraFile / LoadMD5MeshFile
    // depending on the selector, each constructing MD5Parser over the bytes.
    const aiScene *sc1 = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcess_ValidateDataStructure,
        hint,
        props);
    if (sc1) {
        aiReleaseImport(sc1);
    }

    // Route 2: same bytes, opposite auto-load setting, so the default
    // mesh+anim dual-load path in InternReadFile is also driven (a different
    // call ordering of the loaders over identical memory).
    aiPropertyStore *props2 = aiCreatePropertyStore();
    if (props2) {
        aiSetImportPropertyInteger(props2, AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD, 0);
    }
    const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcess_ValidateDataStructure,
        "md5mesh",
        props2);
    if (sc2) {
        aiReleaseImport(sc2);
    }

    if (props) {
        aiReleasePropertyStore(props);
    }
    if (props2) {
        aiReleasePropertyStore(props2);
    }

    aiDetachLogStream(&stream);
    return 0;
}