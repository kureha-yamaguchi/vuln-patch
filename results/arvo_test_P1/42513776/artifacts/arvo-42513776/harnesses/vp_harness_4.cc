#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// C API entry point not used by the reference harness: opens a distinct
// route through aiImportFileFromMemoryWithProperties with an explicit hint,
// driving MD5Importer::InternReadFile's extension-dispatch branch
// (LoadMD5AnimFile / LoadMD5MeshFile selected by extension) into the same
// MD5Parser::ParseHeader -> SkipSpacesAndLineEnd region.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

extern "C" void aiReleaseImport(const aiScene *pScene);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    // Attach a log stream so the ASSIMP_LOG_* calls inside ParseHeader
    // (which touch the buffer) actually run, matching the crash path.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // The recorded PoC bytes (passed verbatim, no re-encoding) are the
    // payload. We keep the (data, size) -> buffer mapping identical to the
    // reference harness: raw bytes, no length prefix.
    const char *buf = reinterpret_cast<const char *>(data);
    const unsigned int len = static_cast<unsigned int>(size);

    // Route 1: force the "md5mesh" extension branch explicitly via hint.
    // This selects LoadMD5MeshFile through InternReadFile's extension
    // dispatch rather than the generic no-hint default path taken by the
    // reference harness. Same bytes, different entry/dispatch into the
    // vulnerable region.
    const aiScene *scMesh = aiImportFileFromMemoryWithProperties(
        buf, len, aiProcessPreset_TargetRealtime_Quality, "md5mesh", nullptr);

    // Route 2: force the "md5anim" extension branch — a sibling loader that
    // also constructs an MD5Parser over the in-memory buffer and reaches
    // ParseHeader / SkipSpacesAndLineEnd via a different code path.
    const aiScene *scAnim = aiImportFileFromMemoryWithProperties(
        buf, len, aiProcessPreset_TargetRealtime_Quality, "md5anim", nullptr);

    // Metamorphic oracle: both the explicit "md5mesh" hint and the generic
    // (empty hint) path dispatch, for MD5 content, into LoadMD5MeshFile over
    // the identical in-memory bytes. A correct implementation must agree on
    // whether the parse yields a scene; if one succeeds and the other fails
    // on the very same buffer (with no crash), that is an inconsistency in
    // how the same parsed state is handled.
    const aiScene *scDefault = aiImportFileFromMemoryWithProperties(
        buf, len, aiProcessPreset_TargetRealtime_Quality, "", nullptr);

    if ((scMesh != nullptr) != (scDefault != nullptr)) {
        fprintf(stderr,
                "[oracle:md5-hint-dispatch] explicit 'md5mesh' hint and empty "
                "hint disagree on parse success for identical bytes\n");
        std::abort();
    }

    if (scMesh) {
        aiReleaseImport(scMesh);
    }
    if (scAnim) {
        aiReleaseImport(scAnim);
    }
    if (scDefault) {
        aiReleaseImport(scDefault);
    }

    aiDetachLogStream(&stream);
    return 0;
}