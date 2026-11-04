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

// H8: AcGetString sibling site in the AC3D text loader.
//
// Root cause (shared class): a token/string reader trusts a terminator
// (quote / line-end / '\0') and advances past the end of the buffer when
// the expected terminator is absent near EOF — exactly the family of
// "buffer token parse trusts terminator" assumptions that CopyNextWord /
// getFloatValue rely on in the Obj MTL importer.
//
// AcGetString(const char *buffer, std::string &out):
//   if (*buffer == '\0') throw;
//   ++buffer;
//   while ('\"' != *buffer) { if (IsLineEnd(*buffer)) break; ++buffer; }
//   ...
// If the AC3D data contains a '"' token start with neither a closing quote
// nor a line-end before the memory buffer ends, the while loop walks past
// the backing store.  To reach it we must get the AC3D importer selected
// (header "AC3Db") and drive a line that parses a quoted string field
// (OBJECT name / texture / etc).
//
// Route: new public entry point for this set -> AC3D text format via the
// "ac" hint, exercising the ACLoader token readers that no accepted
// harness has touched.  The fuzzer owns the quoted-string bytes; we only
// emit the fixed magic + an OBJECT scaffold so the library starts inside
// the AC3D dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a little payload to form a meaningful AC3D body.
    if (size < 1) {
        return 0;
    }

    // Build the AC3D container in the harness.  The magic line selects the
    // AC3D importer; "OBJECT world" then an "OBJECT poly" with a "name"
    // directive whose value is a quoted string drives the string-token
    // reader (AcGetString).  We splice the fuzz bytes into the quoted name
    // field WITHOUT appending our own closing quote, so the fuzzer controls
    // whether the terminator is present or absent near EOF.
    std::string ac;
    ac.reserve(size + 64);
    ac += "AC3Db\n";
    ac += "OBJECT world\n";
    ac += "kids 1\n";
    ac += "OBJECT poly\n";
    // Start the quoted string; the fuzz bytes complete (or fail to close)
    // the token.  Deliberately no trailing '"' added by us.
    ac += "name \"";

    // Append raw fuzz bytes as the string payload.  These may or may not
    // contain the closing quote / newline that AcGetString expects.
    ac.append(reinterpret_cast<const char *>(data), size);

    // NOTE: we intentionally do NOT normalise or terminate the string
    // field; the whole point is to let the reader run off the end if the
    // terminator is missing.  The in-memory buffer length bounds it.

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    {
        Importer importer;
        // Drive the AC3D text path via the in-memory API, using the "ac"
        // hint so MemoryIOSystem backs the ACLoader token readers.
        const aiScene *sc = importer.ReadFileFromMemory(
            ac.data(), ac.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}