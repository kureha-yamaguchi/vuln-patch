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

// Build an OBJ payload that forces control into ObjFileParser::getMaterialLib,
// which constructs ObjFileMtlImporter and runs load() over an MTL buffer.
// The MTL buffer is biased toward the color / transmission / displacement
// directives (ka/kd/ks/ke, Tf, disp...), which are SIBLINGS of the already
// reported getFloatValue() path: load() does ++m_DataIt then dereferences
// without re-checking m_DataItEnd, so a buffer that ends mid-directive
// over-reads the end in getColorRGBA / its CopyNextWord, or in the
// 3-byte "disp" look-ahead *(m_DataIt+1..+3).
//
// Rather than hard-code bytes, we let the fuzzer's mutations of the PoC drive
// the content: the raw (data,size) is appended after our skeleton so mutation
// freely explores truncated directives. The PoC's own "mtllib ..." line still
// works because MemoryIOSystem resolves any mtllib name back to our in-memory
// file content via the fallback path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Carve a 1-byte selector so mutations can pick which sibling directive
    // family to stress; the remainder is the "payload" appended verbatim.
    uint8_t selector = size ? data[0] : 0;
    const uint8_t *payload = size ? data + 1 : data;
    size_t paylen = size ? size - 1 : 0;

    // Construct an OBJ that references a material library, then embeds MTL
    // directives.  Because the importer is chosen by the "obj" hint, the OBJ
    // parser runs; the "mtllib" directive triggers getMaterialLib(), which
    // (failing to open an external file) falls back and ultimately feeds a
    // char buffer to ObjFileMtlImporter.  We additionally put MTL-style lines
    // directly so that whichever path reaches load() sees truncated directives.
    std::string obj;
    obj += "mtllib m\n";

    // Pick a sibling directive family to emphasize.
    const char *sib;
    switch (selector % 5) {
        case 0: sib = "ka"; break;   // ambient color  -> getColorRGBA
        case 1: sib = "kd"; break;   // diffuse color  -> getColorRGBA
        case 2: sib = "ks"; break;   // specular color -> getColorRGBA
        case 3: sib = "Tf"; break;   // transmission   -> getColorRGBA
        default: sib = "disp"; break;// displacement   -> 3-byte lookahead
    }

    // Emit a directive line that is intentionally truncatable: the sibling
    // token immediately followed by the fuzzed payload, no guaranteed newline.
    obj += sib;
    obj.append(reinterpret_cast<const char *>(payload), paylen);

    // Also append raw payload as its own OBJ lines to widen reachable states
    // (usemtl / newmtl / Ns / Ni etc. the mutator may form).
    obj += "\nnewmtl x\nNs";
    obj.append(reinterpret_cast<const char *>(payload), paylen);
    obj += "\nNi";
    obj.append(reinterpret_cast<const char *>(payload), paylen);

    // First parse: OBJ hint, exercising the material-library / MTL load path.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");

        // Oracle: for any correct import that returns a scene, meshes must
        // reference valid material indices.  A fix that merely suppressed the
        // getFloatValue SEGV but left material bookkeeping inconsistent would
        // trip here where no sanitizer looks.
        if (sc != nullptr) {
            for (unsigned m = 0; m < sc->mNumMeshes; ++m) {
                const aiMesh *mesh = sc->mMeshes[m];
                if (mesh == nullptr) {
                    fprintf(stderr, "[oracle:null-mesh] mesh %u is null but counted\n", m);
                    std::abort();
                }
                if (sc->mNumMaterials != 0 &&
                    mesh->mMaterialIndex >= sc->mNumMaterials) {
                    fprintf(stderr,
                            "[oracle:mat-index] mesh %u materialIndex=%u >= numMaterials=%u\n",
                            m, mesh->mMaterialIndex, sc->mNumMaterials);
                    std::abort();
                }
            }
            // Materials array must be consistent with the count.
            if (sc->mNumMaterials != 0 && sc->mMaterials == nullptr) {
                fprintf(stderr, "[oracle:mat-array] numMaterials=%u but mMaterials==null\n",
                        sc->mNumMaterials);
                std::abort();
            }
        }
    }

    // Second parse: feed the SAME bytes with no hint, so the importer-detection
    // path chooses the loader itself.  This reaches the same region through a
    // different entry sequence (format auto-detection -> OBJ), giving a
    // distinct stack to any fault that surfaces.
    {
        Importer importer2;
        importer2.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}