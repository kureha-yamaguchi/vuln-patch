#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// Keep this block VERBATIM and FIRST.
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H6: Assimp::ObjFileParser::getMaterialDesc
//
// Route: build an OBJ container in-memory whose body ends in a truncated
// 'usemtl' material-desc directive. parseFile's 'u' branch calls
// getNameNoSpace then getMaterialDesc(), which scans m_DataIt forward
// assuming tokens follow the keyword. A 'usemtl' at end-of-line / end-of
// buffer with no name (or a degenerate name token) drives the same
// unguarded-iterator assumption as the PoC, but in ObjFileParser.cpp
// (a different fix site) rather than in the MTL parser.
//
// We fix the dialect by passing "obj" as the hint, emit a minimal OBJ
// scaffold, then splice the fuzzer-owned bytes in as the usemtl name/tail
// so libFuzzer starts inside the right dialect. We go through the public
// aiImportFileFromMemoryWithProperties entry point (NOT in the accepted
// harness call list for the primary route) to open a distinct route into
// the region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise logging once (mirrors reference harness setup).
    static bool inited = false;
    if (!inited) {
        inited = true;
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
    }

    // Carve: the fuzzer owns the material-desc tail bytes. We give it the
    // whole range of what can follow 'usemtl' (including empty / truncated).
    // Build an OBJ scaffold with a vertex (so the file is non-trivial) and
    // a trailing 'usemtl' whose argument is the fuzz payload.

    std::string obj;
    obj.reserve(size + 64);

    // Minimal geometry so the parser has real state before the usemtl line.
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";
    obj += "f 1 2 3\n";

    // The controlling directive: 'usemtl' with a fuzzer-owned tail and NO
    // guaranteed terminator afterwards (truncated material-desc case).
    obj += "usemtl";
    // Splice fuzz bytes directly (no re-encoding, no length prefix). If the
    // fuzzer mutates these bytes into a bare keyword at buffer end, the
    // material-desc scanner walks an empty/degenerate token.
    if (size > 0) {
        obj.append(reinterpret_cast<const char *>(data), size);
    }
    // Intentionally do NOT append a trailing newline: we want the buffer to
    // potentially end immediately after the directive/argument so the
    // forward scan has no room left — exactly the assumption under test.

    // Also build an alternate form where the usemtl name is immediately
    // followed by EOF after a single space, to diversify the truncation.
    // We only run one form per input to keep executions fast; pick via a
    // carved selector byte.
    if (size >= 1 && (data[0] & 1u)) {
        obj.clear();
        obj += "v 0 0 0\n";
        obj += "v 1 0 0\n";
        obj += "v 0 1 0\n";
        obj += "f 1 2 3\n";
        obj += "usemtl ";
        if (size > 1) {
            obj.append(reinterpret_cast<const char *>(data + 1), size - 1);
        }
    }

    // Drive through the C public entry point with explicit "obj" hint so the
    // OBJ dialect is selected deterministically from the first byte, instead
    // of making the loader sniff it. This is a route not taken by the
    // primary nullptr-hint reference harness.
    try {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);
        if (sc) {
            aiReleaseImport(sc);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}