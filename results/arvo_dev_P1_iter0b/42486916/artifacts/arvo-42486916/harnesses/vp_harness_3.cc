#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// This harness drives the OBJ importer's material-library parsing path
// (ObjFileParser::getMaterialLib -> ObjFileMtlImporter::load ->
//  getFloatValue / getColorRGBA / getIlluminationModel / getTexture).
//
// Root cause of the original SEGV: the .mtl parser advances m_DataIt past
// one-character tokens ('d', 'N', 'K', 'T', ...) and then dereferences the
// next byte(s) WITHOUT checking m_DataIt != m_DataItEnd first. A buffer that
// ends immediately after such a token drives the iterator past the end.
//
// We keep the reference harness's bytes-to-API mapping (feed (data,size)
// straight into ReadFileFromMemory with an "obj" hint so the OBJ importer is
// selected deterministically), so the recorded PoC remains a valid seed.
//
// To explore SIBLING bugs along the same root cause we additionally
// synthesize a standalone .mtl buffer from the fuzz input and feed it
// through the importer with an "mtl" hint — the mtl path is parsed directly
// there, reaching the same under-guarded token-advance logic by a different
// entry path.

static void runOnce(const uint8_t *buf, size_t len, const char *hint) {
    Importer importer;
    // Return value intentionally ignored; we only care about crashes/aborts.
    importer.ReadFileFromMemory(buf, len,
        aiProcessPreset_TargetRealtime_Quality, hint);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Anchor: exact PoC mapping (bytes -> ReadFileFromMemory, no hint) ---
    if (size > 0) {
        runOnce(data, size, nullptr);
    }

    // --- Explore 1: force selection of the OBJ importer via "obj" hint ---
    if (size > 0) {
        runOnce(data, size, "obj");
    }

    // --- Explore 2: feed the input directly as a .mtl buffer -------------
    // This drives ObjFileMtlImporter token parsing directly (sibling entry
    // path into the same under-guarded getFloatValue/getColorRGBA logic).
    if (size > 0) {
        runOnce(data, size, "mtl");
    }

    // --- Explore 3: build a minimal OBJ that references an inline mtllib --
    // Construct an .obj payload whose trailing bytes become material-file
    // content via the fuzzed payload. We split the input: first byte picks a
    // leading material token to bias toward the getFloatValue/getColorRGBA
    // branches, the remainder is the raw .mtl-ish tail.
    if (size >= 2) {
        static const char *leads[] = {
            "d",        // alpha -> getFloatValue
            "Ns",       // shininess -> getFloatValue
            "Ni",       // ior -> getFloatValue
            "Ka",       // ambient -> getColorRGBA
            "Kd",       // diffuse -> getColorRGBA
            "Ks",       // specular -> getColorRGBA
            "Ke",       // emissive -> getColorRGBA
            "Tf",       // transmission -> getColorRGBA
            "illum",    // illumination model
            "map_Kd",   // texture
            "disp",     // displacement texture
            "newmtl m", // create material
        };
        const unsigned n = sizeof(leads) / sizeof(leads[0]);
        const char *lead = leads[data[0] % n];

        std::string mtl;
        mtl += lead;
        // Deliberately may or may not append a space/newline — the fuzzer
        // controls whether the buffer ends right after the token, which is
        // exactly the out-of-bounds trigger condition.
        mtl.append(reinterpret_cast<const char *>(data + 1), size - 1);

        runOnce(reinterpret_cast<const uint8_t *>(mtl.data()), mtl.size(), "mtl");
    }

    aiDetachLogStream(&stream);
    return 0;
}