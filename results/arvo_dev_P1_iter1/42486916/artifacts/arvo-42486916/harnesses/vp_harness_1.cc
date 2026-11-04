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

// Root cause under study: ObjFileMtlImporter::load() dereferences
// m_pModel->m_pCurrentMaterial for every material directive (d, Ns, Ni,
// Ka/Kd/Ks/Ke, Tf, illum, map_*, bump, refl, disp) without checking that a
// "newmtl" has created a current material first. The PoC reaches this by making
// the OBJ's "mtllib" point at the in-memory magic file, i.e. the OBJ buffer
// itself is re-parsed as an MTL file.

static const char kMagic[] = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // 1) Anchor: identical bytes-to-API mapping as the reference harness.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    if (size == 0) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // 2) EXPLORE around the anchor to probe the same MTL-parsing root cause
    //     along paths the fuzzed input alone may not reliably construct.
    //
    //     The crash requires:
    //       (a) the OBJ file to contain a "mtllib <name>" directive, and
    //       (b) the referenced material file to be openable so its contents
    //           are handed to ObjFileMtlImporter, and
    //       (c) that material content to contain a float/color/texture
    //           directive while m_pCurrentMaterial is still unset.
    //
    //     To keep the OSS-Fuzz MemoryIOSystem happy, the "mtllib" must point at
    //     the in-memory magic filename so the MTL re-reads the same buffer.
    //
    //     We synthesize a small OBJ whose mtllib points at the magic file and
    //     whose own body (interpreted later as MTL) carries a mutated material
    //     directive drawn from the fuzzed input. This stresses getFloatValue /
    //     getColorRGBA / getTexture with no preceding "newmtl".

    // Pick a material directive line from the fuzzed input, prefixed by a
    // directive-selector byte so mutations explore each sibling path.
    static const char *directives[] = {
        "d",       // Alpha value -> getFloatValue
        "Ns",      // Specular exponent -> getFloatValue
        "Ni",      // Index of refraction -> getFloatValue
        "Ka",      // Ambient color -> getColorRGBA
        "Kd",      // Diffuse color -> getColorRGBA
        "Ks",      // Specular color -> getColorRGBA
        "Ke",      // Emissive color -> getColorRGBA
        "Tf",      // Transmission color -> getColorRGBA
        "illum",   // Illumination model -> getIlluminationModel
        "map_Kd",  // Texture -> getTexture
        "bump",    // bump -> getTexture
        "refl",    // refl -> getTexture
        "disp",    // displacement -> getTexture
    };
    const size_t nDir = sizeof(directives) / sizeof(directives[0]);

    uint8_t sel = data[0];
    const char *dir = directives[sel % nDir];

    // Use the remaining fuzz bytes as the directive's payload (arguments).
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    std::string obj;
    // mtllib pointing back at the magic in-memory file re-parses this buffer
    // as MTL -- exactly the path the PoC exercises.
    obj += "mtllib ";
    obj += kMagic;
    obj += "\n";

    // The MTL directive under test, with NO preceding "newmtl" so the current
    // material is the default (or null depending on parse order). Fuzzed bytes
    // fill the numeric/text operand field.
    obj += dir;
    obj += ' ';
    for (size_t i = 0; i < payloadLen; ++i) {
        char c = (char)payload[i];
        // Keep line structure intact-ish but let most bytes through so
        // mutations can produce truncated/garbage floats.
        if (c == '\0') c = ' ';
        obj += c;
    }
    obj += "\n";

    {
        Importer importer;
        importer.ReadFileFromMemory(obj.data(), obj.size(),
                                    aiProcessPreset_TargetRealtime_Quality, "obj");
    }

    // 3) Second variant: route material content straight through, interpreting
    //    the whole fuzzed blob as MTL text referenced by a trivial OBJ. This
    //    lets mutations drive the full ObjFileMtlImporter::load() state machine
    //    (including whitespace/EOF edge cases in CopyNextWord / fast_atof).
    {
        std::string obj2;
        obj2 += "mtllib ";
        obj2 += kMagic;
        obj2 += "\n";
        // Append raw fuzz bytes as further MTL-ish lines.
        for (size_t i = 0; i < size; ++i) {
            char c = (char)data[i];
            obj2 += (c == '\0') ? ' ' : c;
        }
        obj2 += "\n";

        Importer importer;
        importer.ReadFileFromMemory(obj2.data(), obj2.size(),
                                    aiProcessPreset_TargetRealtime_Quality, "obj");
    }

    aiDetachLogStream(&stream);
    return 0;
}