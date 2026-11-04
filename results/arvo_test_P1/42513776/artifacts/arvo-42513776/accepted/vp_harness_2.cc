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

// Route into the MD5 parser region via a DIFFERENT public C entry point
// (aiImportFileFromMemoryWithProperties) and via the md5anim extension branch
// in MD5Importer::InternReadFile, which also constructs MD5Parser and calls
// ParseHeader() -> SkipSpacesAndLineEnd() on an unterminated in-memory buffer.
//
// The anchored PoC maps bytes->API the same way as the reference harness:
// the raw (data,size) become the in-memory file buffer; only the extension
// hint differs, selecting a sibling parse path with the same root cause.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Use the first byte to pick which MD5 sub-parser the same bytes are driven
    // through. All of these reach MD5Parser::ParseHeader()/SkipSpacesAndLineEnd()
    // via InternReadFile's extension dispatch, but along routes the reference
    // harness (hint == nullptr -> mesh+anim default) does not isolate.
    const char *hint;
    switch (data[0] % 3u) {
        case 0:  hint = "md5anim";   break;  // -> LoadMD5AnimFile  (sibling route)
        case 1:  hint = "md5camera"; break;  // -> LoadMD5CameraFile (sibling route)
        default: hint = "md5mesh";   break;  // -> LoadMD5MeshFile
    }

    // Anchor: feed the PoC bytes verbatim as the in-memory file contents.
    // aiImportFileFromMemoryWithProperties is a public C route-in not exercised
    // by the existing fuzz target (which uses Importer::ReadFileFromMemory).
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        hint,
        nullptr);

    if (sc != nullptr) {
        aiReleaseImport(sc);
    }

    // Second pass: drive the very same bytes through the C++ Importer API but
    // force the md5anim path by naming the hint, re-entering the region a
    // different way so the fixed build explores the anim parser too.
    {
        Importer importer;
        const aiScene *sc2 = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            "md5anim");
        (void)sc2; // owned by importer; freed on destruction
    }

    aiDetachLogStream(&stream);
    return 0;
}