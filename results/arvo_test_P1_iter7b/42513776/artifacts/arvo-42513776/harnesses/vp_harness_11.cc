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

// H6: AC3D (.ac) text dialect sibling of the MD5 unbounded-scan root cause.
//
// Root cause: text parsers in assimp trust that a token is followed by a
// terminator (whitespace / line-end / NUL) that lives *inside* the buffer.
// AcSkipToNextToken -> SkipSpaces only logs on EOF, it does not stop, so
// scanning continues past end-of-data when a file ends mid-token.
//
// We build a minimal valid AC3D container in the harness ("AC3Db\n") so the
// library commits to the AC3D branch, then splice the fuzz bytes into the
// body as raw tokens with NO guaranteed trailing newline/terminator. The
// fuzzer owns the body bytes, which is exactly the field that controls
// whether a token runs to the heap boundary unterminated.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Minimal AC3D magic + version header that routes InternReadFile into the
    // AC3D text parser. "AC3Db" is the version-b magic recognised by assimp.
    static const char kHeader[] = "AC3Db\n";
    const size_t headerLen = sizeof(kHeader) - 1; // exclude trailing NUL

    // Carve a one-byte "mode selector" from the fuzz stream so mutations can
    // explore a couple of container shapes around the same anchor, without
    // clamping the body bytes the parser actually scans.
    uint8_t mode = 0;
    const uint8_t *body = data;
    size_t bodyLen = size;
    if (size >= 1) {
        mode = data[0];
        body = data + 1;
        bodyLen = size - 1;
    }

    // Assemble the in-memory file. We deliberately do NOT append a trailing
    // newline or NUL to the body: if the body ends mid-token, the AC3D scanner
    // must still stop at the buffer boundary. ReadFileFromMemory wraps this in
    // a MemoryIOSystem of exactly this length, so there is no slack past the
    // end for an unbounded scan to safely land in.
    std::vector<char> buf;
    buf.reserve(headerLen + 16 + bodyLen);
    buf.insert(buf.end(), kHeader, kHeader + headerLen);

    switch (mode & 0x03) {
        case 0:
            // Bare body right after header: tokens may run to EOF.
            buf.insert(buf.end(), body, body + bodyLen);
            break;
        case 1:
            // Start an OBJECT block so the token-oriented statement parser is
            // engaged, then hand control to the fuzz bytes mid-statement.
            {
                static const char kObj[] = "OBJECT ";
                buf.insert(buf.end(), kObj, kObj + (sizeof(kObj) - 1));
                buf.insert(buf.end(), body, body + bodyLen);
            }
            break;
        case 2:
            // numvert-style token prefix: a count keyword followed by fuzzed
            // bytes that may terminate the count/value scan at EOF.
            {
                static const char kNv[] = "numvert ";
                buf.insert(buf.end(), kNv, kNv + (sizeof(kNv) - 1));
                buf.insert(buf.end(), body, body + bodyLen);
            }
            break;
        default:
            // "name" token expecting a quoted/whitespace-delimited value,
            // left unterminated.
            {
                static const char kName[] = "name ";
                buf.insert(buf.end(), kName, kName + (sizeof(kName) - 1));
                buf.insert(buf.end(), body, body + bodyLen);
            }
            break;
    }

    if (buf.empty()) {
        return 0;
    }

    // Drive the AC3D text parser. Same byte-to-API mapping as the reference
    // harness (raw memory buffer, no length prefix, no re-encoding), but with
    // the "ac" hint forcing the dialect so the fuzzer explores a route the
    // MD5 harnesses never take.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "ac");
    (void)sc;

    return 0;
}