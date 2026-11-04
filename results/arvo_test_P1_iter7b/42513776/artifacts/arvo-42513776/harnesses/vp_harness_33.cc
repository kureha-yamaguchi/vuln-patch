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

// Build an MD5 container with a fixed, valid header prefix and splice the
// fuzz bytes into the version-line / trailing region that the Skip* scanners
// walk.  We deliberately leave the buffer *un*terminated at the controlled
// field so that SkipSpacesAndLineEnd / the manual loop in ParseHeader can run
// off the end if the bound is not enforced.
//
// New route vs. the accepted set:
//   * forces the IMPORT_MD5_NO_ANIM_AUTOLOAD config path (mCconfigNoAutoLoad),
//     which re-routes InternReadFile to the single-file dispatch and lets us
//     drive the md5anim loader as a first-class entry (LoadMD5AnimFile) with
//     a hint-selected dialect, before the mesh fallback.
//   * adds an oracle: parsing the SAME header bytes with an explicit trailing
//     newline must not turn a successful import into a failure purely because
//     of the missing terminator -- any correct bounded scanner treats
//     "ends mid-token" and "ends with newline then EOF" consistently w.r.t.
//     not reading out of bounds.  We only compare success/failure nullity.

static Importer *makeImporter(bool noAutoLoad) {
    Importer *imp = new Importer();
    // Distinct option set: force single-part MD5 handling.
    imp->SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", noAutoLoad);
    return imp;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a byte to carve a dialect selector.
    if (size == 0) {
        return 0;
    }

    // Carve a dialect selector from the first fuzz byte (full range given to
    // the fuzzer, not clamped to a "safe" value).
    const unsigned sel = data[0] % 3u;
    const char *hint = (sel == 0) ? "md5anim"
                     : (sel == 1) ? "md5camera"
                                  : "md5mesh";

    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    // Build the container: a valid header magic/version prefix followed by the
    // raw fuzz payload spliced in.  This starts execution inside the MD5
    // dialect so the fuzzer does not have to rediscover the format, while the
    // trailing payload controls where the Skip* scanners end up relative to
    // end-of-buffer.
    static const char kHeader[] = "MD5Version 10 ";
    const size_t headerLen = sizeof(kHeader) - 1;

    // Buffer A: header + payload, NO trailing terminator/newline (the case the
    // root cause is about: file ends mid-token).
    size_t lenA = headerLen + payloadLen;
    char *bufA = (char *)malloc(lenA ? lenA : 1);
    if (!bufA) {
        return 0;
    }
    memcpy(bufA, kHeader, headerLen);
    if (payloadLen) {
        memcpy(bufA + headerLen, payload, payloadLen);
    }

    // Buffer B: same bytes but with a guaranteed line end + a few terminators
    // appended, so the header line definitely closes within bounds.
    size_t lenB = lenA + 2;
    char *bufB = (char *)malloc(lenB ? lenB : 1);
    if (!bufB) {
        free(bufA);
        return 0;
    }
    if (lenA) {
        memcpy(bufB, bufA, lenA);
    }
    bufB[lenA] = '\n';
    bufB[lenA + 1] = '\0';

    // Drive the "new" option path first with the un-terminated buffer.  This is
    // the real work on the fuzzed input through a route (NO_ANIM_AUTOLOAD +
    // hint-selected dialect) that the accepted harnesses do not take.
    bool nullA = true;
    {
        Importer *impA = makeImporter(true);
        const aiScene *scA =
            impA->ReadFileFromMemory(bufA, lenA ? lenA : 1,
                                     aiProcessPreset_TargetRealtime_Quality,
                                     hint);
        nullA = (scA == nullptr);
        delete impA; // importer owns the scene; do not free it ourselves
    }

    // Now the terminated buffer through the same route.
    bool nullB = true;
    {
        Importer *impB = makeImporter(true);
        const aiScene *scB =
            impB->ReadFileFromMemory(bufB, lenB,
                                     aiProcessPreset_TargetRealtime_Quality,
                                     hint);
        nullB = (scB == nullptr);
        delete impB;
    }

    // Oracle: appending a line terminator after the version line must not, on
    // its own, convert a *successful* parse into a *failed* one.  A correctly
    // bounded parser stops at EOF regardless of the terminator; if the
    // un-terminated form "succeeds" only because it wandered into adjacent
    // heap and the terminated form fails, that is evidence of the unbounded
    // scan assumption.  (We only flag success->failure, which no correct
    // bounded implementation should exhibit from this transform.)
    if (!nullA && nullB) {
        fprintf(stderr,
                "[oracle:md5-header-term] unterminated header parsed but "
                "terminated form rejected (hint=%s)\n", hint);
        std::abort();
    }

    free(bufA);
    free(bufB);
    return 0;
}