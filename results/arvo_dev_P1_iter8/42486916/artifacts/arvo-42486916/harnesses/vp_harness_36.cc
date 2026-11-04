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

// Drive one in-memory OBJ buffer through the full import pipeline.
static void run_obj(const uint8_t *buf, size_t len) {
    try {
        Importer importer;
        // Same byte-to-API mapping as the reference harness, but with an
        // explicit "obj" hint so the MemoryIOSystem fallback path parses the
        // same buffer as both the .obj and the resolved mtllib material file.
        const aiScene *sc = importer.ReadFileFromMemory(
            buf, len, aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    } catch (...) {
        // Library may throw; swallow like the project does.
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) {
        return 0;
    }

    // ---- ANCHOR ----
    // Feed the raw PoC bytes to the API exactly as the reference harness does.
    // (Reference used hint=nullptr; we use "obj" so the recorded PoC — which
    // relies on the MemoryIOSystem fallback re-parsing the obj buffer as the
    // mtllib target — still takes the ObjFileParser -> getMaterialLib ->
    // ObjFileMtlImporter::load route, reaching the same region.)
    run_obj(data, size);

    // ---- EXPLORE (H1: ObjFileMtlImporter::getColorRGBA) ----
    // Build an OBJ whose mtllib token resolves (via the MemoryIOSystem
    // fallback) to this very buffer, and whose tail is a color directive
    // (Ka/Kd/Ks/Ke/Tf) placed at/near the end of the buffer with no values.
    // load()'s 'k'/'K'/'T' branches do ++m_DataIt then call getColorRGBA,
    // which calls getFloatValue three times on the unguarded iterator; a
    // truncated color line walks m_DataIt past m_DataItEnd — the same
    // root-cause assumption as the float branch, but a different inner frame.
    //
    // Fuzzer owns the controlling fields: which color directive is selected
    // and how much (if any) tail follows it before the buffer ends.
    {
        // Carve controlling fields from the fuzz bytes.
        uint8_t sel = data[0];          // selects the directive variant
        uint8_t tail_mode = (size > 1) ? data[1] : 0; // how we truncate the tail

        // Choose a color directive from the fuzzed selector.
        static const char *kDirs[] = {
            "Ka", "Kd", "Ks", "Ke", "Tf", // color branches
        };
        const char *dir = kDirs[sel % (sizeof(kDirs) / sizeof(kDirs[0]))];

        std::string obj;
        // The mtllib line: the filename token is irrelevant for the fallback
        // path (Open on it fails, then the fallback material file name is the
        // obj file name with extension swapped -> the same in-memory buffer).
        obj += "mtllib material.mtl\n";
        // Force a fresh material so m_pCurrentMaterial is valid.
        obj += "newmtl m\n";

        // Now place the color directive. Depending on tail_mode, emit it with
        // a varying truncated tail so getColorRGBA's getFloatValue calls run
        // off the end of the buffer.
        switch (tail_mode & 0x7) {
            case 0:
                // Directive flush at end of buffer, no newline, no value.
                obj += dir;
                break;
            case 1:
                // Directive + single space, nothing after.
                obj += dir;
                obj += ' ';
                break;
            case 2:
                // Directive + one partial numeric component only (missing g/b).
                obj += dir;
                obj += " 0.5";
                break;
            case 3:
                // Directive + two components (missing third).
                obj += dir;
                obj += " 0.5 0.5";
                break;
            case 4:
                // Only first char of directive, e.g. 'K'/'T', then EOF.
                obj += dir[0];
                break;
            case 5:
                // Directive + tab, nothing after.
                obj += dir;
                obj += '\t';
                break;
            case 6:
                // Directive then immediate newline (empty value), then EOF.
                obj += dir;
                obj += '\n';
                break;
            default:
                // Directive followed by fuzz-controlled raw tail from input.
                obj += dir;
                obj += ' ';
                if (size > 2) {
                    obj.append(reinterpret_cast<const char *>(data + 2), size - 2);
                }
                break;
        }

        run_obj(reinterpret_cast<const uint8_t *>(obj.data()), obj.size());
    }

    return 0;
}