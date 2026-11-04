#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Project headers (kept verbatim and first, per the reference harness)
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Public C entry point into the same region, distinct from ReadFileFromMemory:
#include <assimp/aiScene.h>  // guarded below if not present

// aiImportFileFromMemoryWithProperties lives in cimport.h / Assimp.cpp public API
#include <assimp/cimport.h>

using namespace Assimp;

// Build an md5camera-dialect container in the harness so the fuzzer starts
// inside the right branch (extension == "md5camera" -> LoadMD5CameraFile ->
// MD5Parser::ParseHeader -> SkipSpacesAndLineEnd).
//
// The controlling field for the root cause is the presence/absence of a
// trailing line end after the "MD5Version 10" line, plus whatever trailing
// token bytes follow with NO terminator. We carve those from the fuzz input
// and splice them after a fixed, valid header prefix.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a tiny control byte to let the fuzzer toggle header shape, and
    // use the rest as the raw tail spliced after "MD5Version 10".
    if (size < 1) {
        return 0;
    }

    const uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Fixed header prefix that routes into ParseHeader's version scan.
    // Deliberately emit it WITHOUT a trailing newline so the unbounded
    // SkipSpacesAndLineEnd / manual IsLineEnd loop can walk off the end
    // when the fuzzed tail also lacks a terminator.
    static const char kVersionLine[] = "MD5Version 10";
    const size_t kVersionLen = sizeof(kVersionLine) - 1;

    // Optionally inject a single space after the version number (controlled
    // by ctrl) so the strtoul10 + SkipLine chain still advances but can end
    // mid-token. Give the fuzzer the whole range; do not clamp to "safe".
    bool addSpace = (ctrl & 0x01) != 0;

    // Compose the in-memory file: version prefix + optional space + fuzzed tail.
    // The tail is appended raw with NO added terminator, so a tail that ends
    // mid-token leaves the buffer unterminated at exactly the spot the parser
    // trusts to be bounded.
    size_t bufLen = kVersionLen + (addSpace ? 1 : 0) + payloadLen;
    if (bufLen == 0) {
        return 0;
    }

    char *buf = (char *)malloc(bufLen);
    if (!buf) {
        return 0;
    }
    size_t off = 0;
    memcpy(buf + off, kVersionLine, kVersionLen);
    off += kVersionLen;
    if (addSpace) {
        buf[off++] = ' ';
    }
    if (payloadLen) {
        memcpy(buf + off, payload, payloadLen);
        off += payloadLen;
    }

    // Attach a log stream like the reference harness so logging-path code
    // (ASSIMP_LOG_INFO inside ParseHeader) is exercised, not short-circuited.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // NEW ROUTE: use the public C API aiImportFileFromMemoryWithProperties
    // with the "md5camera" hint, which drives
    //   aiImportFileFromMemoryWithProperties
    //     -> Importer::ReadFileFromMemory
    //       -> ... -> MD5Importer::InternReadFile
    //         -> LoadMD5CameraFile()      <-- H3 target branch
    //           -> MD5Parser::ParseHeader -> SkipSpacesAndLineEnd
    //
    // This hits the extension=="md5camera" branch of InternReadFile, a path
    // no accepted harness takes (they go through the default md5mesh branch).
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        buf,
        (unsigned int)bufLen,
        aiProcessPreset_TargetRealtime_Quality,
        "md5camera",
        nullptr);

    if (sc) {
        aiReleaseImport(sc);
    }

    // Also drive the same bytes once more through the C++ Importer with the
    // md5camera hint, re-entrant use of a fresh importer, so the fixed build
    // continues to explore this dialect even after the known crash is gone.
    {
        Importer importer;
        const aiScene *sc2 = importer.ReadFileFromMemory(
            buf,
            bufLen,
            aiProcessPreset_TargetRealtime_Quality,
            "md5camera");
        (void)sc2; // owned by importer; do not free
    }

    aiDetachLogStream(&stream);

    free(buf);
    return 0;
}