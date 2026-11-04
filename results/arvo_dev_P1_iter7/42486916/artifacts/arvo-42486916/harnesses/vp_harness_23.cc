#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H8: AcGetString (AC3D text format).
//
// Root-cause family: a token/word reader that trusts its terminator and
// advances/dereferences past the buffer end. In AcGetString the loop
// `while ('\"' != *buffer)` only breaks on a '"' or a line-end; a string
// field that opens its quote but never closes it (and whose containing
// buffer has no '\0'/line-end bound before the end) makes *buffer read past
// the end of the backing memory. This parallels CopyNextWord in
// getFloatValue of the OBJ/MTL crash.
//
// ANCHOR: keep the reference harness byte-to-API mapping intact so the
// recorded OBJ/MTL PoC still drives the original crash. We first run the
// generic ReadFileFromMemory with no hint (exactly as the reference harness
// does), which reproduces the anchored path for the seed PoC.
//
// EXPLORE: additionally, build an AC3D container in-harness with the fixed
// 'AC3Db' magic and an OBJECT whose 'name "' token is filled from the fuzz
// bytes and deliberately left unclosed, then drive the AC3D importer through
// a DISTINCT public entry point (aiImportFileFromMemory with the "ac" hint).
// This opens a new route into the region's shared assumption via the AC3D
// text-token reader that no accepted harness exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- ANCHOR: exact reference byte-to-API mapping (no hint) ----
    // This keeps the recorded OBJ/MTL PoC a valid, crashing seed.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    }

    // ---- EXPLORE: AC3D text format, unclosed string token ----
    // Carve the fuzz payload into the AC3D OBJECT name string field.
    // Build the container so the library starts inside the AC3D dialect.
    //
    // Guard: do not route arbitrary bytes through the generic auto-detect
    // path here (that reached unrelated irrXML/AMF defects); we explicitly
    // force the AC3D importer with the "ac" hint and an AC3D magic header so
    // execution stays in the AC3D token-reading region.

    std::string ac;
    ac.reserve(size + 64);
    ac += "AC3Db\n";          // required AC3D magic/version header
    ac += "OBJECT world\n";
    ac += "kids 1\n";
    ac += "OBJECT poly\n";
    // 'name' directive: AcGetString is invoked on the token after "name".
    // Open the quote but intentionally leave the string unclosed so the
    // reader may walk toward the buffer end looking for the matching '"'.
    ac += "name \"";
    // Splice the fuzz-controlled bytes directly as the (unterminated) string
    // contents. Give the fuzzer the full range: do not inject a closing quote
    // or newline, so the controlling field is free to violate the terminator
    // assumption.
    ac.append(reinterpret_cast<const char *>(data), size);

    // Drive through a DIFFERENT public entry point than the anchor, with the
    // AC3D hint so the AC3D importer (and AcGetString) is selected.
    const aiScene *acScene = aiImportFileFromMemory(
        ac.data(),
        static_cast<unsigned int>(ac.size()),
        0u,          // no post-processing: keep per-input work small/fast
        "ac");
    if (acScene) {
        aiReleaseImport(acScene);
    }

    return 0;
}