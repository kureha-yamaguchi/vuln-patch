#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Assimp;

// One-time library init flag.
static bool g_inited = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_inited) {
        // Attach a log sink once so the importer's logging paths are live,
        // matching the reference harness environment.
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        g_inited = true;
    }

    // ----------------------------------------------------------------------
    // EXPLORE (new route): build an OBJ container in-harness that drives the
    // OBJ-side material path in ObjFileParser::parseFile -- the 'u' (usemtl)
    // branch -> getMaterialDesc, and face lines ('f'/'l'/'p') -> getFace,
    // BEFORE any newmtl/mtllib creates a real material. This reaches
    // parseFile's material-state handling along a route the reference
    // harness (generic ReadFileFromMemory) does not steer toward, and does
    // so through aiImportFileFromMemoryWithProperties with an explicit
    // "obj" hint -- a public entry point not used by the anchor call below.
    //
    // The fuzzer owns the material-name token and the face-index tokens:
    // they are carved directly from the input bytes and spliced into the
    // OBJ fields that matter, with no clamping.
    // ----------------------------------------------------------------------
    if (size >= 4) {
        // Carve a material-name token and a face-index token from the bytes.
        // Split the payload in half: first half -> material name field,
        // second half -> face index field. Keep raw bytes (fuzzer owns them)
        // but strip embedded newlines so the lines stay on their own lines.
        size_t half = size / 2;

        std::string matTok;
        matTok.reserve(half);
        for (size_t i = 0; i < half; ++i) {
            char c = (char)data[i];
            if (c == '\n' || c == '\r' || c == '\0') c = '_';
            matTok.push_back(c);
        }

        std::string faceTok;
        faceTok.reserve(size - half);
        for (size_t i = half; i < size; ++i) {
            char c = (char)data[i];
            if (c == '\n' || c == '\r' || c == '\0') c = ' ';
            faceTok.push_back(c);
        }

        // Fixed OBJ scaffold: a few vertices, then a usemtl referencing an
        // undefined/fuzzer-controlled material name, then face/line/point
        // statements with fuzzer-controlled indices -- all appearing before
        // any newmtl or mtllib so no real material context exists.
        std::string obj;
        obj += "o fuzzobj\n";
        obj += "v 0 0 0\n";
        obj += "v 1 0 0\n";
        obj += "v 0 1 0\n";
        obj += "vt 0 0\n";
        obj += "vn 0 0 1\n";
        // OBJ-side material desc path (parseFile 'u' branch) with no prior
        // material definition -- exercises getMaterialDesc on undefined mtl.
        obj += "usemtl " + matTok + "\n";
        // Face / line / point statements -> getFace, indices from fuzzer.
        obj += "f " + faceTok + "\n";
        obj += "l " + faceTok + "\n";
        obj += "p " + faceTok + "\n";
        // A group / smoothing / object line to vary parser state.
        obj += "g " + matTok + "\n";
        obj += "s " + faceTok + "\n";
        // A second usemtl pointing at the fuzzer token again (re-use path).
        obj += "usemtl " + matTok + "\n";
        obj += "f 1 2 3\n";

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj");
        (void)sc;
    }

    // ----------------------------------------------------------------------
    // ANCHOR: feed the raw (data, size) bytes to the API exactly the way the
    // reference harness does -- same buffer, same flags-equivalent, hint
    // nullptr -- so the seeded PoC reaches the MemoryIO self-reference
    // mtllib route and the known getFloatValue/getColorRGBA/getTexture
    // sinks via the self-referential MTL, preserving the PoC's validity as
    // a seed. On the fixed build this returns cleanly and the explore route
    // above is where the fuzzer continues.
    // ----------------------------------------------------------------------
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        (void)sc;
    }

    return 0;
}