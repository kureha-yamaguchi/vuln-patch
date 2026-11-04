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

using namespace Assimp;

// H6: AcSkipToNextToken (AC3D .ac text dialect).
//
// Root cause under test: text scanners (SkipSpaces / SkipToNextToken) trust a
// terminator that may be absent and walk past the end of the heap buffer when
// the file ends mid-token with no trailing whitespace/EOL.
//
// Route: ReadFileFromMemory(buf, len, 0 /*no post-processing*/, "ac")
//   -> AC3D InternReadFile -> token scanning -> AcSkipToNextToken at EOF.
//
// We build the AC3D container in the harness ("AC3Db\n" magic) and splice the
// fuzzer bytes into the body so the library starts inside the AC3D parser.
//
// To also keep the recorded MD5 PoC meaningful for this set, we additionally
// drive the SAME raw bytes through the MD5 mesh path (hint "md5mesh") which is
// exactly how the reference harness's PoC reaches the unbounded header scan.
//
// Crucially we pass pFlags = 0 (no post-processing) so we do NOT drive the
// RemoveRedundantMats / scale / validation post stages that produced unrelated
// ai_assert aborts, and we route explicitly by hint (never the nullptr hint
// that fans out to OpenGEX/ODDL).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- Route 1 (NEW ROUTE, H6): AC3D text dialect -----------------------
    // Build a minimal AC3D container: magic line then the fuzzer-owned body.
    // The body may end mid-token with no newline, which is exactly the
    // condition AcSkipToNextToken / SkipSpaces fail to bound.
    {
        static const char kMagic[] = "AC3Db\n";
        const size_t magicLen = sizeof(kMagic) - 1;

        std::string ac;
        ac.reserve(magicLen + size);
        ac.append(kMagic, magicLen);
        ac.append(reinterpret_cast<const char *>(data), size);

        Importer importer;
        // pFlags = 0: no post-processing stages (avoids unrelated aborts).
        importer.ReadFileFromMemory(ac.data(), ac.size(), 0, "ac");
        // Scene (if any) is owned by importer; do not free.
    }

    // ---- Route 2 (anchor): MD5 mesh dialect -------------------------------
    // Feed the raw fuzz bytes to the MD5 mesh loader exactly as the reference
    // harness delivers the PoC (same bytes, no prefix, no re-encoding). The
    // recorded PoC ("MD5Version 10...") reaches ParseHeader's unbounded scan
    // through this path. We select the hint "md5mesh" so routing is explicit
    // rather than the nullptr fan-out path.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size, 0, "md5mesh");
    }

    return 0;
}