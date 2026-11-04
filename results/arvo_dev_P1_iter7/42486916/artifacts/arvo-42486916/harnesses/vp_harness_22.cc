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

// H8: AcGetString (AC3D text format) sibling.
//
// Root cause family: a text-token reader that advances past a terminator it
// trusts to appear. AcGetString() skips the opening quote with ++buffer, then
// loops `while ('\"' != *buffer)` reading until a closing quote; its only
// bounds are IsLineEnd and the implicit NUL that fast parsers assume. A string
// field whose closing quote (and line-end) is missing near the end of the
// buffer makes the reader walk off the end — the same "parse trusts terminator"
// assumption the OBJ/MTL getFloatValue path makes via CopyNextWord.
//
// Route: build an AC3D container in the harness (magic "AC3Db" + OBJECT World +
// a name "..." token truncated so the closing quote is absent), splice the
// fuzzer-owned bytes into the string field, and drive it through
// Importer::ReadFileFromMemory with the "ac" hint so the AC3D loader (a public
// entry point no accepted harness exercises) parses it.
//
// We DELIBERATELY force the "ac" hint so the input is never auto-detected as
// AMF/XML or any other format (avoids the unrelated irrXML heap-overflow).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep teardown/setup like the reference harness.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Carve a single controlling field: the content placed inside the AC3D
    // string token. Give the fuzzer the whole remaining range; do NOT clamp
    // to anything "safe" (no forced closing quote, no forced newline).
    //
    // Scaffold is the fixed AC3D magic + object keyword lines. The fuzz bytes
    // own the string field that AcGetString() will walk.
    //
    // We intentionally open the string with a '"' but let the fuzzer decide
    // whether/where a closing '"' or line-end appears — that is exactly the
    // condition that drives AcGetString past the buffer.

    std::string ac;
    ac.reserve(size + 64);
    ac += "AC3Db\n";
    ac += "MATERIAL \"\" rgb 1 1 1 amb 0 0 0 emis 0 0 0 spec 0 0 0 shi 0 trans 0\n";
    ac += "OBJECT world\n";
    ac += "name \"";          // begin the string token; closing quote omitted on purpose

    // Splice the fuzzer bytes directly into the string field (raw, no re-encode).
    // These bytes may or may not contain a closing quote / newline — that is
    // the point.
    ac.append(reinterpret_cast<const char *>(data), size);

    // NOTE: we purposely do NOT append a trailing newline or closing quote.
    // The MemoryIOSystem backing hands the parser a buffer of exactly this
    // length; AcGetString relies on hitting '\"' or a line-end that may never
    // come before the buffer ends.

    {
        Importer importer;
        // Force the AC3D dialect via the hint so detection cannot route this
        // input into AMF/XML or another subsystem. No post-processing to keep
        // per-input work small and the route focused on the loader.
        const aiScene *sc = importer.ReadFileFromMemory(
            ac.data(), ac.size(), 0u, "ac");
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}