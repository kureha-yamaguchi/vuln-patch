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

// Build a single in-memory buffer that is parsed as OBJ by ReadFileFromMemory.
// It contains a 'mtllib' directive; when the named material file cannot be
// opened the OBJ parser falls back to "<objname-minus-3-chars>mtl", which under
// MemoryIOSystem resolves back to the same magic buffer -> the buffer is then
// re-parsed as an MTL dialect. If that re-parse lands on a color directive
// (Ka/Kd/Ks/Ke) whose line is truncated mid-color, getColorRGBA walks past the
// buffer end (sibling H4 of the getFloatValue root cause).
//
// We craft the fuzzable region as the tail of the buffer: a color directive
// letter plus a controllable, possibly-incomplete set of component tokens.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Route 1 (anchor): feed the raw PoC bytes straight through the generic
    // public API exactly like the reference harness, so the recorded PoC still
    // reaches the vulnerable site.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    nullptr);
    }

    // Route 2 (exploration): build an OBJ container that forces the MTL color
    // branch via the mtllib fallback mechanism, and drive it through the
    // alternate public C entry point aiImportFileFromMemoryWithProperties.
    if (size >= 1) {
        // Carve a color-directive selector and component bytes from the fuzz
        // input. Give the fuzzer full control over how many / which tokens and
        // whether the line is terminated.
        const char dirs[4] = { 'a', 'd', 's', 'e' };
        unsigned char sel = data[0];
        char which = dirs[sel & 3];

        std::string buf;
        // OBJ content: a vertex to make the file plausible, then the mtllib
        // directive. The material name is chosen so that opening it fails and
        // the parser takes the fallback path that re-reads this same buffer as
        // an MTL file.
        buf += "v 0 0 0\n";
        buf += "mtllib nonexistent_material_name\n";

        // Now append MTL-dialect content. When this whole buffer is re-parsed
        // as MTL, 'newmtl' creates a current material so the color pointer is
        // valid, and the 'K<which>' color directive is the thing we truncate.
        buf += "newmtl m\n";
        buf += 'K';
        buf += which;

        // Append component bytes directly from the fuzz input, WITHOUT ensuring
        // a terminating newline or a full triple of numbers. This lets the
        // color line end mid-component / exactly at the buffer end.
        //
        // The number of appended bytes, their content, and the presence of a
        // trailing newline are all fuzzer-controlled.
        for (size_t i = 1; i < size; ++i) {
            char c = (char)data[i];
            // Keep NULs in: an embedded NUL can prematurely end the usable
            // buffer tail, which is exactly the condition the root cause needs.
            buf += c;
        }
        // Deliberately do NOT append a trailing '\n'. The buffer may end exactly
        // at the directive char or mid-color, exercising the missing end check.

        aiImportFileFromMemoryWithProperties(
            buf.data(),
            (unsigned int)buf.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);
    }

    // Route 3 (exploration): a minimal MTL-as-OBJ buffer whose tail is ONLY the
    // color directive letter with no following bytes at all -- the extreme case
    // of H4 where the directive char is the final byte of the buffer. Drive it
    // through the C++ Importer::ReadFileFromMemory with an explicit "obj" hint.
    if (size >= 2) {
        const char dirs[4] = { 'a', 'd', 's', 'e' };
        char which = dirs[data[1] & 3];

        std::string tiny;
        tiny += "mtllib x\n";
        tiny += "newmtl m\n";
        tiny += 'K';
        tiny += which; // buffer ends right here: '*m_DataIt' after ++ is at end

        Importer importer2;
        importer2.ReadFileFromMemory(tiny.data(), (unsigned int)tiny.size(),
                                     aiProcessPreset_TargetRealtime_Quality,
                                     "obj");
    }

    return 0;
}