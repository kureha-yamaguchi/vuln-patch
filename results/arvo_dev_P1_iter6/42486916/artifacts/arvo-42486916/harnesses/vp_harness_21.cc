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

// Build an OBJ buffer that forces the Obj importer to self-reference as MTL
// (via the magic mtllib filename) and places a color-RGBA keyword line
// BEFORE any 'newmtl', exercising the H2 color path in ObjFileMtlImporter::load.
static void buildObjVariant(const uint8_t *data, size_t size,
                            std::vector<char> &out) {
    // Fixed scaffold: a color keyword line first (fuzzer owns letter + components),
    // then the self-referencing mtllib directive whose name re-opens the same buffer.
    // The '$$$___magic___$$$' token is the MemoryIOSystem magic filename fragment;
    // using it as the mtllib name makes the OBJ buffer itself be parsed as MTL.
    const char *magic = "$$$___magic___$$$";

    // Carve: first byte selects the color keyword letter among a/d/s/e (K path)
    // or 'f' (Tf transparent path). Default to 'd' if nothing.
    char letter = 'd';
    const uint8_t *payload = data;
    size_t payloadLen = size;
    if (size >= 1) {
        uint8_t sel = data[0] % 5;
        switch (sel) {
            case 0: letter = 'a'; break; // Ka
            case 1: letter = 'd'; break; // Kd
            case 2: letter = 's'; break; // Ks
            case 3: letter = 'e'; break; // Ke
            case 4: letter = 'f'; break; // Tf (handled below)
        }
        payload = data + 1;
        payloadLen = size - 1;
    }

    // Append color keyword line with no preceding newmtl.
    if (letter == 'f') {
        const char *line = "Tf ";
        out.insert(out.end(), line, line + 3);
    } else {
        out.push_back('K');
        out.push_back(letter);
        out.push_back(' ');
    }

    // Splice fuzz payload bytes directly into the color-component field so the
    // fuzzer owns the values that getColorRGBA/fast_atof will parse.
    // Keep it on one line (strip newlines in this segment lightly by capping length).
    size_t useLen = payloadLen;
    if (useLen > 24) useLen = 24;
    for (size_t i = 0; i < useLen; ++i) {
        char c = (char)payload[i];
        if (c == '\n' || c == '\r') c = ' ';
        out.push_back(c);
    }
    out.push_back('\n');

    // The self-referencing mtllib line.
    const char *mt = "mtllib ";
    out.insert(out.end(), mt, mt + 7);
    out.insert(out.end(), magic, magic + std::strlen(magic));
    out.push_back('\n');

    // Add a couple of geometry lines so the OBJ is non-trivial.
    const char *geo = "v 0 0 0\nf 1 1 1\n";
    out.insert(out.end(), geo, geo + std::strlen(geo));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    static aiLogStream stream;
    if (!inited) {
        stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) {
        return 0;
    }

    // ---- NEW ROUTE: public C API aiImportFileFromMemoryWithProperties with a
    // property store, and the hint ".obj" to steer the Obj importer directly.
    // This drives the same bytes through a code path the accepted set does not
    // use (property store + explicit hint), before the anchored crash site.
    aiPropertyStore *props = aiCreatePropertyStore();
    aiSetImportPropertyInteger(props, "PP_PTV_KEEP_HIERARCHY", 1);

    // First: feed the RAW PoC bytes exactly like the reference harness maps them,
    // so the recorded PoC still reaches ObjFileMtlImporter::getFloatValue.
    // We use the C API variant (property store) + explicit obj hint as the new route.
    const aiScene *scA = aiImportFileFromMemoryWithProperties(
        (const char *)data, (unsigned int)size,
        aiProcessPreset_TargetRealtime_Quality, "obj", props);

    // ---- EXPLORATION: build an engineered OBJ variant whose first MTL property
    // line is a color-RGBA keyword (Ka/Kd/Ks/Ke or Tf) before any newmtl, with
    // fuzz-owned color components. This exercises the H2 getColorRGBA null-material
    // path distinctly from the raw PoC's 'd' float path.
    std::vector<char> variant;
    buildObjVariant(data, size, variant);

    const aiScene *scB = nullptr;
    if (!variant.empty()) {
        scB = aiImportFileFromMemoryWithProperties(
            variant.data(), (unsigned int)variant.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj", props);
    }

    // ---- METAMORPHIC / DETERMINISM ORACLE ----
    // Importing identical bytes twice through the same public entry point must be
    // deterministic with respect to success/failure. A fix that leaves undefined
    // behaviour (e.g. a conditionally-null material whose read sometimes "works")
    // can surface as nondeterministic acceptance. Re-import the engineered variant
    // and compare the success/failure decision.
    if (!variant.empty()) {
        const aiScene *scB2 = aiImportFileFromMemoryWithProperties(
            variant.data(), (unsigned int)variant.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj", props);
        bool ok1 = (scB != nullptr);
        bool ok2 = (scB2 != nullptr);
        if (ok1 != ok2) {
            fprintf(stderr,
                "[oracle:obj-mtl-determinism] identical MTL-color input gave "
                "different accept/reject across two imports (%d vs %d)\n",
                (int)ok1, (int)ok2);
            std::abort();
        }
        if (scB2) aiReleaseImport(scB2);
    }

    if (scA) aiReleaseImport(scA);
    if (scB) aiReleaseImport(scB);
    aiReleasePropertyStore(props);

    return 0;
}