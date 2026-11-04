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
#include <assimp/importerdesc.h>

// C-API property store route — a public entry point not configured by the
// accepted harnesses in this configuration.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve the color keyword letter (a/d/s/e) and the raw color-component
    // payload from the fuzz bytes. The fuzzer owns these fully — no clamping.
    const uint8_t ctrl = data[0];
    char kind;
    switch (ctrl & 0x3) {
        case 0: kind = 'a'; break; // Ka -> ambient
        case 1: kind = 'd'; break; // Kd -> diffuse
        case 2: kind = 's'; break; // Ks -> specular
        default: kind = 'e'; break; // Ke -> emissive
    }
    // Second control bit selects K vs T (transparent) family to also exercise
    // the 'T'/'f' color-RGBA branch, which writes through the same NULL material.
    const bool useTf = (ctrl & 0x4) != 0;

    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build an OBJ that self-references itself as its own MTL via the magic
    // memory filename, so MemoryIOSystem hands this very buffer back as the MTL.
    // The MTL content places a color keyword BEFORE any 'newmtl', violating the
    // "current material always exists" assumption in ObjFileMtlImporter::load().
    std::string obj;
    obj += "mtllib ";
    obj += kMagic;
    obj += "\n";

    // Color property line consumed as MTL (same buffer re-opened). The fuzzer
    // owns the component text that follows the keyword.
    if (useTf) {
        obj += "Tf ";
    } else {
        obj += 'K';
        obj += kind;
        obj += ' ';
    }
    // Splice the fuzz payload directly into the color-component field.
    obj.append(reinterpret_cast<const char *>(payload), payloadLen);
    obj += "\n";

    // A minimal trailing geometry line to keep the OBJ non-trivial. Still no
    // 'newmtl', so the MTL re-parse of this buffer has a NULL current material.
    obj += "v 0 0 0\n";

    // Route A: C-API with a configured property store (public entry point /
    // option path not exercised by the accepted harnesses).
    aiPropertyStore *store = aiCreatePropertyStore();
    const aiScene *scA = aiImportFileFromMemoryWithProperties(
        obj.data(), static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Fast, "obj", store);

    // Route B: re-import the identical bytes through the C++ Importer to compare
    // outcomes (metamorphic: two independent importer instances on identical
    // input must agree on success/failure).
    bool successA = (scA != nullptr);
    unsigned int matCountA = 0;
    if (scA != nullptr) {
        matCountA = scA->mNumMaterials;
    }

    {
        Assimp::Importer importer;
        const aiScene *scB = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Fast, "obj");
        bool successB = (scB != nullptr);

        // Oracle: equivalent inputs (byte-identical) processed by two distinct
        // library call paths must map to equal success/failure. A fix that only
        // suppresses the symptom on one path (e.g. guards the C++ Importer but
        // leaves the C API property-store path reaching the NULL material) will
        // disagree here without any sanitizer firing.
        if (successA != successB) {
            fprintf(stderr,
                "[oracle:obj-mtl-color-path-divergence] "
                "capi=%d cpp=%d for identical self-ref MTL color input\n",
                (int)successA, (int)successB);
            std::abort();
        }

        if (successB) {
            // Oracle: a successfully parsed OBJ (even one whose MTL had a color
            // keyword before any newmtl) must expose at least one material,
            // because the importer always creates a default material. Zero
            // materials on a non-null scene would indicate the material-state
            // assumption was quietly bypassed rather than correctly handled.
            if (scB->mNumMaterials == 0) {
                fprintf(stderr,
                    "[oracle:obj-missing-default-material] "
                    "scene has no materials after MTL color-before-newmtl\n");
                std::abort();
            }
            // Cross-check the two routes report the same material count.
            if (successA && matCountA != scB->mNumMaterials) {
                fprintf(stderr,
                    "[oracle:obj-material-count-divergence] "
                    "capi=%u cpp=%u\n", matCountA, scB->mNumMaterials);
                std::abort();
            }
        }
    }

    // scA is owned by the global C-API scene table; release via the C API.
    if (scA != nullptr) {
        aiReleaseImport(scA);
    }
    aiReleasePropertyStore(store);

    return 0;
}