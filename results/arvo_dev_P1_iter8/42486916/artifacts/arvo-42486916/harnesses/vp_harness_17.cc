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

// H9: AcGetString (AC3D dialect) sibling route.
//
// Root cause under study: a parser advances past a one-char match and then
// dereferences/copies from the iterator without re-checking against the end.
// AcGetString does ++buffer then reads *buffer in a loop, assuming a closing
// '"' or a line terminator appears before the NUL. A quoted string that runs
// to the very end of the AC3D buffer with no closing quote and no newline
// makes the same "data remains after the token" assumption that the OBJ/MTL
// crash violates.
//
// Anchor: we still feed the raw (data,size) bytes to ReadFileFromMemory the
// same way the reference harness does, so the recorded OBJ PoC remains a valid
// seed and reaches the known getFloatValue site. Then we EXPLORE: we build an
// AC3D container in-harness around the fuzzed bytes and drive a second
// ReadFileFromMemory with the "ac" hint so the AC3D loader (AcGetString) is
// exercised on the same mutated input.

static void run_ac3d_variant(const uint8_t *data, size_t size) {
    // Build a minimal AC3D file. The magic "AC3Db" must be at the start for
    // the AC3D loader to accept the stream. We then splice the fuzzed bytes
    // into a quoted-string context so the OBJECT name / string parser runs.
    //
    // Layout we emit:
    //   AC3Db\n
    //   OBJECT world\n
    //   name "<fuzz bytes, no closing quote, no trailing newline>
    //
    // The trailing opening quote with no terminator is the degenerate case
    // that exercises AcGetString's unguarded ++buffer / *buffer loop.
    std::string ac;
    ac.reserve(size + 40);
    ac += "AC3Db\n";
    ac += "OBJECT world\n";
    ac += "name \"";
    // Append the fuzz bytes verbatim as the (possibly unterminated) string
    // payload. The fuzzer owns these bytes; we deliberately do NOT append a
    // closing quote or newline so the EOF/EOL handling is stressed. Mutations
    // that DO include quotes/newlines explore the other branches.
    ac.append(reinterpret_cast<const char *>(data), size);

    try {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            ac.data(), ac.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc;
    } catch (...) {
        return;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Initialise logging once (mirror the reference harness setup).
    static bool initialised = false;
    static aiLogStream stream;
    if (!initialised) {
        stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        initialised = true;
    }

    // --- ANCHOR ---------------------------------------------------------
    // Keep the reference harness's exact byte-to-API mapping so the recorded
    // PoC (an OBJ referencing an mtllib) still reaches getFloatValue. No
    // length prefix, no re-encoding, no hint (dialect auto-detected).
    try {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    } catch (...) {
        // Swallow and continue to the explored route; an escaped exception
        // would be a harness fault, not a finding.
    }

    // --- EXPLORE: H9 AC3D / AcGetString route ---------------------------
    // Drive the same mutated bytes through the AC3D loader so the sibling
    // unterminated-string site is reached on the fixed build.
    run_ac3d_variant(data, size);

    return 0;
}