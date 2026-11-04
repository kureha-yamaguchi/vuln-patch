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

// H6: AcSkipToNextToken (AC3D .ac text dialect) sibling of the MD5 unbounded
// scan. The anchor remains the recorded PoC fed verbatim to ReadFileFromMemory
// with a nullptr hint (exactly as the reference harness does), so the MD5
// route still crashes the vulnerable build. The EXPLORE phase builds a minimal
// AC3D container in-harness and drives the same fuzz bytes through the AC3D
// text scanner via the "ac" hint, reaching AcSkipToNextToken / SkipSpaces with
// the buffer at end-of-data.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- ANCHOR: reproduce the reference harness's byte-to-API mapping ----
    // Pass (data, size) straight through with a nullptr hint. This is the exact
    // path the recorded PoC was shaped for; it reaches MD5Parser::ParseHeader /
    // SkipSpacesAndLineEnd on the vulnerable build.
    //
    // NOTE: we deliberately use aiProcess_ValidateDataStructure only (a light
    // pass) instead of aiProcessPreset_TargetRealtime_Quality so the harness
    // does not drive the heavy post-processing stages (RemoveRedundantMats,
    // etc.) that produce unrelated ai_assert aborts. The MD5 scan defect fires
    // during parsing, before any post-process stage.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, 0 /* no post-processing */, nullptr);
        (void)sc;
    }

    // ---- EXPLORE: H6 AC3D text dialect route ----
    // Build a minimal AC3D container: the fixed magic/version header "AC3Db\n"
    // then splice the fuzz bytes as the body. AC3D's text scanner reads tokens
    // line by line and calls AcSkipToNextToken -> SkipSpaces, which only logs
    // (not stops) on EOF, so parsing walks past end-of-data when the body ends
    // mid-token with no trailing whitespace/EOL. We give the fuzzer the whole
    // body range (not clamped to a valid shape).
    {
        static const char kHeader[] = "AC3Db\n";
        const size_t hdrLen = sizeof(kHeader) - 1;

        // Keep per-input work small: cap the spliced body so we stay fast.
        size_t bodyLen = size;
        if (bodyLen > 4096) {
            bodyLen = 4096;
        }

        size_t total = hdrLen + bodyLen;
        char *buf = (char *)malloc(total);
        if (buf) {
            memcpy(buf, kHeader, hdrLen);
            memcpy(buf + hdrLen, data, bodyLen);

            Importer importer;
            // Hint "ac" routes to the AC3D importer. No post-processing, so we
            // stay in the text-scanning region and avoid unrelated aborts.
            const aiScene *sc = importer.ReadFileFromMemory(
                buf, total, 0, "ac");
            (void)sc;

            free(buf);
        }
    }

    return 0;
}