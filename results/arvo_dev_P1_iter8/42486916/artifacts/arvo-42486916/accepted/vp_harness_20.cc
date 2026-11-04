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

// H9: drive the AC3D (.ac) dialect sibling of the OBJ/MTL unchecked-iterator
// root cause. AcGetString in code/AssetLib/AC/ACLoader.cpp scans forward from
// an opening '"' and assumes a terminator exists before the buffer end; a
// truncated / unterminated quoted string at buffer end walks past the buffer.
//
// ANCHOR: the recorded PoC is an OBJ file that triggers the MTL float parser.
// We feed the raw (data,size) bytes to ReadFileFromMemory the same way the
// reference harness does (same buffer, no length prefix, no re-encoding), but
// with an explicit "obj" hint so auto-detection cannot wander into the AMF /
// irrXML path (an unrelated bug we must steer away from). This keeps the PoC
// crashing on the vulnerable build at the known MTL site.
//
// EXPLORE: we ALSO construct a minimal AC3D container in the harness and drive
// those same fuzz bytes through the AC3D loader with an explicit "ac" hint,
// opening the new route into AcGetString with its unguarded forward scan.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ------------------------------------------------------------------
    // Route 1 (ANCHOR): feed the raw PoC bytes to the OBJ importer exactly
    // as the reference harness feeds them, but pin the hint to "obj" so
    // content auto-detection cannot pick AMF/irrXML. This reproduces the
    // original MTL getFloatValue path on the vulnerable build.
    // ------------------------------------------------------------------
    {
        Importer importer;
        try {
            importer.ReadFileFromMemory(
                data, size,
                aiProcessPreset_TargetRealtime_Quality,
                "obj");
        } catch (...) {
            // swallow: library may throw; an escape would be a harness fault
        }
    }

    // ------------------------------------------------------------------
    // Route 2 (EXPLORE): build a minimal AC3D container and splice the fuzz
    // bytes into a quoted-string field with NO closing quote and NO newline
    // at buffer end, so AcGetString scans past m_DataItEnd. We always use an
    // explicit "ac" hint so this never reaches the AMF/irrXML auto-detect
    // path. The fuzzer owns the string payload bytes entirely.
    // ------------------------------------------------------------------
    {
        std::vector<char> ac;

        // AC3D magic/version header line. "AC3Db" selects the AC3D loader.
        static const char hdr[] = "AC3Db\n";
        ac.insert(ac.end(), hdr, hdr + (sizeof(hdr) - 1));

        // An OBJECT line so the loader proceeds into token/string parsing.
        static const char objline[] = "OBJECT world\n";
        ac.insert(ac.end(), objline, objline + (sizeof(objline) - 1));

        // A "name" directive followed by an opening quote and then the fuzz
        // bytes, deliberately WITHOUT a closing quote or trailing newline so
        // the quoted-string scan can run off the end of the buffer.
        static const char nameline[] = "name \"";
        ac.insert(ac.end(), nameline, nameline + (sizeof(nameline) - 1));

        // Splice the fuzz bytes, but strip any closing quote / line-end chars
        // so the unterminated condition is preserved at buffer end.
        for (size_t i = 0; i < size; ++i) {
            char c = (char)data[i];
            if (c == '"' || c == '\n' || c == '\r' || c == '\0') {
                c = ' ';
            }
            ac.push_back(c);
        }

        // Note: intentionally no closing quote, no newline at the end.

        if (!ac.empty()) {
            Importer importer;
            try {
                importer.ReadFileFromMemory(
                    ac.data(), ac.size(),
                    aiProcessPreset_TargetRealtime_Quality,
                    "ac");
            } catch (...) {
                // swallow
            }
        }
    }

    return 0;
}