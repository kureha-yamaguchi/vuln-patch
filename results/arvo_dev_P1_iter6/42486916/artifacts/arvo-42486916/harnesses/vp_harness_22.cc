#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Build an OBJ buffer that self-references itself as the material library via
// the MemoryIOSystem magic filename, and whose first material-property line is
// a color-RGBA keyword (Ka/Kd/Ks/Ke/Tf) with NO preceding 'newmtl'. This drives
// ObjFileMtlImporter::load -> getColorRGBA(&m_pCurrentMaterial->...), which is a
// write through a NULL material (H2: color path, distinct fix site from alpha).
static void buildColorVariant(std::vector<char> &out, const uint8_t *data, size_t size) {
    // The magic filename MemoryIOSystem recognises as "re-open my own buffer".
    static const char *magic = "$$$___magic___$$$";

    // Carve the controlling fields from the fuzz bytes:
    //   byte 0 selects the color keyword letter (a/d/s/e -> Ka/Kd/Ks/Ke, else Tf)
    //   the remaining bytes become the raw RGBA component text (not clamped).
    char kw[4];
    if (size >= 1) {
        uint8_t sel = data[0] % 5u;
        switch (sel) {
            case 0: kw[0] = 'K'; kw[1] = 'a'; kw[2] = ' '; kw[3] = 0; break;
            case 1: kw[0] = 'K'; kw[1] = 'd'; kw[2] = ' '; kw[3] = 0; break;
            case 2: kw[0] = 'K'; kw[1] = 's'; kw[2] = ' '; kw[3] = 0; break;
            case 3: kw[0] = 'K'; kw[1] = 'e'; kw[2] = ' '; kw[3] = 0; break;
            default: kw[0] = 'T'; kw[1] = 'f'; kw[2] = ' '; kw[3] = 0; break;
        }
    } else {
        kw[0] = 'K'; kw[1] = 'd'; kw[2] = ' '; kw[3] = 0;
    }

    // Emit the color keyword line FIRST (before any newmtl) so load() dereferences
    // the NULL current material in the color branch.
    out.insert(out.end(), kw, kw + std::strlen(kw));
    // Append the fuzzer-owned component text as the RGBA values (whole range).
    if (size > 1) {
        out.insert(out.end(), reinterpret_cast<const char *>(data + 1),
                   reinterpret_cast<const char *>(data + size));
    } else {
        static const char *fallback = "1 1 1";
        out.insert(out.end(), fallback, fallback + std::strlen(fallback));
    }
    out.push_back('\n');

    // Now the OBJ directive that makes the parser load this same buffer as MTL.
    static const char *mtl = "mtllib ";
    out.insert(out.end(), mtl, mtl + std::strlen(mtl));
    out.insert(out.end(), magic, magic + std::strlen(magic));
    out.push_back('\n');

    // A tiny geometry line keeps the OBJ above ObjMinSize.
    static const char *geo = "v 0 0 0\n";
    out.insert(out.end(), geo, geo + std::strlen(geo));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- NEW ROUTE (runs first, real work before the anchor) -------------
    // Build a color-RGBA MTL variant (H2) and drive it through the C entry point
    // aiImportFileFromMemoryWithProperties with a non-null "obj" hint. This opens
    // a route no accepted harness takes: the hint shapes the fallback .mtl name
    // and forces the OBJ importer by extension rather than by content sniffing.
    {
        std::vector<char> variant;
        buildColorVariant(variant, data, size);
        if (!variant.empty()) {
            const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
                variant.data(),
                static_cast<unsigned int>(variant.size()),
                aiProcess_ValidateDataStructure,
                "obj",
                nullptr);
            if (sc2) {
                aiReleaseImport(sc2);
            }
        }
    }

    // ---- ANCHOR: keep the reference harness's exact byte-to-API mapping ----
    // Pass (data, size) straight through, no prefix consumed, no re-encoding, so
    // the recorded PoC still reaches ObjFileMtlImporter via ReadFileFromMemory.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc; // owned by importer
    }

    aiDetachLogStream(&stream);
    return 0;
}