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

// H8: drive the AC3D text parser's token reader (AcGetString) which, like
// CopyNextWord in the OBJ MTL path, trusts the buffer terminator / line-end
// and advances through '"'-delimited string fields. We construct a minimal
// AC3D container with a 'name "...' token whose closing quote is deliberately
// omitted near the end of the buffer, and splice the fuzz bytes into the
// string field so the fuzzer owns exactly the controlling token content.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time log attach so output is captured the same way the reference
    // harness does; harmless to leave attached across runs.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    if (size < 1) {
        return 0;
    }

    // --- Route 1: the assigned NEW route into AcGetString via the AC3D parser.
    // Build an AC3D text file. The magic 'AC3Db' makes the loader accept the
    // dialect; an OBJECT block with a 'name "' field exercises AcGetString.
    // We leave the string field's closing quote off (or let the fuzzer decide
    // whether it ever appears), so the token scanner walks toward the buffer
    // end — the same "trusts the terminator" assumption as the OBJ path.
    {
        std::string ac;
        ac.reserve(size + 64);
        ac += "AC3Db\n";
        ac += "MATERIAL \"";
        // first chunk of fuzz bytes go into a material-name string token
        size_t split = (size_t)data[0] % (size + 1);
        for (size_t i = 0; i < split && i < size; ++i) {
            ac += (char)data[i];
        }
        // deliberately NO closing quote here for the material name token,
        // so AcGetString scans to end-of-line / end-of-buffer.
        ac += "\n";
        ac += "OBJECT world\n";
        ac += "kids 1\n";
        ac += "OBJECT poly\n";
        ac += "name \"";
        // remainder of fuzz bytes go into the object 'name' string token,
        // again with no reliable closing quote.
        for (size_t i = split; i < size; ++i) {
            ac += (char)data[i];
        }
        // intentionally omit the closing '"' so the parser's string reader
        // keeps advancing; a trailing newline lets IsLineEnd eventually fire
        // (or not, if the fuzzer fills the field with non-line-end bytes).
        if (size & 1) {
            ac += "\n";
        }

        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            ac.data(), ac.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc;

        aiDetachLogStream(&stream);
    }

    // --- Route 2 (anchor): keep the recorded PoC's byte-to-API mapping intact
    // so the seeded OBJ PoC still reaches its parser; this runs after the new
    // AC3D route so that on a fixed build the new route is explored first.
    {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;

        aiDetachLogStream(&stream);
    }

    return 0;
}