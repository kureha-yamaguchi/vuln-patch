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

// Public C API that no accepted harness has driven with the md5anim hint,
// and which carries an explicit property store through a different route
// into Importer::ReadFileFromMemory -> InternReadFile -> LoadMD5AnimFile.
#include <assimp/cexport.h>

using namespace Assimp;

// H2: drive md5anim dialect into MD5Parser::ParseHeader via the anim loader.
//
// Route divergence from prior harnesses:
//   * uses the C entry point aiImportFileFromMemoryWithProperties (with a
//     non-null aiPropertyStore) instead of C++ Importer::ReadFileFromMemory;
//   * passes the "md5anim" hint so InternReadFile dispatches to
//     LoadMD5AnimFile rather than LoadMD5MeshFile;
//   * also exercises aiCreatePropertyStore / aiReleasePropertyStore and
//     aiReleaseImport, project functions not in the already-called set.
//
// The MD5 header grammar is identical across dialects, so an md5anim buffer
// that begins "MD5Version 10" and ends mid-token (no trailing newline) hits
// the same unbounded SkipSpacesAndLineEnd / `while(!IsLineEnd(*buffer++))`
// overrun from a different loader entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time library init via a predefined log stream (matches reference).
    static bool inited = false;
    static aiLogStream stream;
    if (!inited) {
        stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // Build the md5anim container in the harness: fixed header prefix that
    // routes through ParseHeader, then splice the raw fuzz bytes directly
    // after it so the fuzzer controls whether the version line / following
    // token is terminated. We intentionally do NOT append a trailing newline
    // or NUL to the logical payload, so an unterminated tail overruns.
    //
    // Prefix chosen so TokenMatch(buffer,"MD5Version",10) succeeds and
    // strtoul10 sees "10", driving execution into the trailing manual scan
    // and SkipSpacesAndLineEnd with no bound against end-of-buffer.
    static const char kPrefix[] = "MD5Version 10";
    const size_t prefixLen = sizeof(kPrefix) - 1;

    // Keep total work small.
    if (size > (1u << 16)) {
        size = 1u << 16;
    }

    const size_t total = prefixLen + size;
    // Exact-size buffer (no extra NUL) so ASan sees the real end-of-data.
    char *buf = static_cast<char *>(std::malloc(total ? total : 1));
    if (!buf) {
        return 0;
    }
    std::memcpy(buf, kPrefix, prefixLen);
    if (size) {
        std::memcpy(buf + prefixLen, data, size);
    }

    // Route in through the C property-store entry point with the md5anim hint.
    aiPropertyStore *props = aiCreatePropertyStore();

    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        buf,
        static_cast<unsigned int>(total),
        aiProcessPreset_TargetRealtime_Quality,
        "md5anim",
        props);

    if (sc) {
        aiReleaseImport(sc);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    std::free(buf);
    return 0;
}