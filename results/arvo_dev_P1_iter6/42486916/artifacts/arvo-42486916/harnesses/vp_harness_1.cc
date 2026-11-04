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

// H2: drive ObjFileMtlImporter::load() into the color-RGBA path
// (getColorRGBA(&m_pModel->m_pCurrentMaterial->ambient/diffuse/specular/emissive/transparent))
// with no preceding 'newmtl' line, so m_pCurrentMaterial is NULL.
//
// Route: ReadFileFromMemory -> OBJ importer -> parseFile 'mtllib' ->
//        getMaterialLib opens the self-referencing magic MTL (same buffer) ->
//        ObjFileMtlImporter::load() sees a 'K'/'T' color line first.
//
// The magic filename AI_MEMORYIO_MAGIC_FILENAME is what MemoryIOSystem hands
// back as the same input buffer. We embed it literally in the OBJ 'mtllib'
// line so the MTL data == the OBJ data, which (by design) has no 'newmtl'.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least 1 byte to choose the color keyword variant, and a few
    // payload bytes to shape the color components.
    if (size < 1) {
        return 0;
    }

    // Byte 0 selects which color-RGBA keyword letter we emit first.
    // The fuzzer owns this selection across the whole range of branches:
    //   Ka / Kd / Ks / Ke (the 'K'/'k' switch) and Tf (the 'T' switch).
    static const char *kColorLines[] = {
        "Ka",  // ambient
        "Kd",  // diffuse
        "Ks",  // specular
        "Ke",  // emissive
        "Tf",  // transparent
        "ka",  // lowercase ambient
        "kd",  // lowercase diffuse
        "ks",  // lowercase specular
        "ke",  // lowercase emissive
    };
    const unsigned nVariants = sizeof(kColorLines) / sizeof(kColorLines[0]);
    const char *keyword = kColorLines[data[0] % nVariants];

    // Remainder is the color-component payload (interpreted as text by
    // fast_atof inside getColorRGBA); do NOT clamp to "safe" numbers.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the in-memory OBJ container.
    //
    // Line 1: a vertex so the file is not rejected as trivially empty and
    //         the parser is firmly in OBJ mode.
    // Line 2: 'mtllib <magic>' causing getMaterialLib to re-open this very
    //         buffer as the MTL.
    // Line 3+: because MTL == OBJ, the MTL parser re-reads these same lines.
    //          The first per-material color keyword it reaches dereferences
    //          m_pModel->m_pCurrentMaterial (NULL, no 'newmtl' seen).
    //
    // To make the color keyword the FIRST material-relevant statement the
    // MTL pass acts on, we place it right after the mtllib line. The 'v'
    // and 'mtllib' lines fall through the MTL switch default (skipLine),
    // except 'm' for 'mtllib' which triggers getTexture()/skipLine — benign
    // without a crash since getTexture also assumes a current material; but
    // our explicit color line is what we carve for this harness.

    std::string obj;
    obj.reserve(64 + payloadLen);

    obj += "v 0 0 0\n";
    obj += "mtllib ";
    obj += AI_MEMORYIO_MAGIC_FILENAME; // self-referencing magic file name
    obj += "\n";

    // The targeted color line, with fuzzer-controlled components.
    obj += keyword;
    obj += ' ';
    if (payloadLen > 0) {
        obj.append(reinterpret_cast<const char *>(payload), payloadLen);
    } else {
        obj += "1 1 1";
    }
    obj += "\n";

    // Initialize library once.
    static bool inited = false;
    if (!inited) {
        inited = true;
        // nothing persistent required; Importer manages its own state
    }

    Importer importer;
    // pHint = "obj" steers selection to the OBJ importer and shapes the
    // fallback ".mtl" name; keeps us on the direct route into the region.
    const aiScene *sc = importer.ReadFileFromMemory(
        obj.data(), obj.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj");
    (void)sc;

    return 0;
}