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

// The magic filename MemoryIOSystem uses to re-open the input buffer as a
// referenced external file. Declared in include/assimp/MemoryIOWrapper.h.
#ifndef AI_MEMORYIO_MAGIC_FILENAME
#define AI_MEMORYIO_MAGIC_FILENAME "$$$___magic___$$$"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // ----------------------------------------------------------------
    // Route A (anchor): feed the raw PoC bytes to ReadFileFromMemory
    // exactly the way the reference harness does. The recorded PoC is an
    // OBJ that says 'mtllib $$$___magic___$$$' and whose own buffer lacks a
    // 'newmtl', so the MTL importer dereferences a NULL current material.
    // Keeping this verbatim preserves the PoC's byte->API mapping so the
    // seed still triggers.
    // ----------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    // ----------------------------------------------------------------
    // Route B (explore, H2 - color-RGBA path): build an OBJ container in
    // the harness that references itself as its own material library, with
    // a leading color keyword line ('Ka'/'Kd'/'Ks'/'Ke'/'Tf') BEFORE any
    // 'newmtl'. This drives ObjFileMtlImporter::load into the
    // getColorRGBA(&m_pModel->m_pCurrentMaterial->ambient/...) branch while
    // m_pCurrentMaterial is still NULL -- the sibling of the alpha ('d')
    // crash that a fix guarding only the 'd' branch would miss.
    //
    // The fuzzer owns the keyword letter and the three color component
    // fields; these come straight from the fuzz bytes, unclamped.
    // ----------------------------------------------------------------
    {
        // byte 0 selects the color keyword variant.
        unsigned char sel = data[0];

        // Keyword forms we want to reach in load():
        //   'K' + 'a'/'d'/'s'/'e'  -> ambient/diffuse/specular/emissive
        //   'T' + 'f'              -> transparent
        const char *keyword;
        switch (sel % 5) {
            case 0: keyword = "Ka"; break;
            case 1: keyword = "Kd"; break;
            case 2: keyword = "Ks"; break;
            case 3: keyword = "Ke"; break;
            default: keyword = "Tf"; break;
        }

        // The remainder of the fuzz input becomes the raw text after the
        // keyword on the color line -- i.e. the component values that
        // getColorRGBA/fast_atof will consume. Pass them through unmodified
        // so the fuzzer controls the numeric fields and the surrounding
        // whitespace / line-end placement.
        const uint8_t *payload = data + 1;
        size_t payload_len = size - 1;

        std::string obj;
        obj.reserve(payload_len + 64);

        // OBJ line that makes the OBJ parser re-open this very buffer as the
        // material library (through MemoryIOSystem's magic filename).
        obj += "mtllib ";
        obj += AI_MEMORYIO_MAGIC_FILENAME;
        obj += "\n";

        // The color-property line BEFORE any 'newmtl': this is what violates
        // the "a current material always exists" assumption.
        obj += keyword;
        obj += " ";
        obj.append(reinterpret_cast<const char *>(payload), payload_len);
        obj += "\n";

        // When this buffer is re-opened as the MTL, the first relevant line
        // encountered is the color keyword above (the 'mtllib' line itself
        // is skipped by load()'s 'm' case which routes to getTexture, but
        // the color line comes right after). To be certain load() hits the
        // color branch first within the MTL view, also emit a trailing copy
        // so a mutated split still lands on a color keyword early.
        obj += keyword;
        obj += " 1 1 1\n";

        Importer importer;
        // Use a hint so the OBJ importer is selected deterministically.
        importer.ReadFileFromMemory(obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
    }

    // ----------------------------------------------------------------
    // Route C (explore, C API entry point not used by the main route):
    // reach the region through aiImportFileFromMemoryWithProperties, a
    // distinct public entry that funnels into the same ObjFileParser /
    // ObjFileMtlImporter path. Drive the self-referencing color container
    // through it as well, so on a fixed build the fuzzer can explore from
    // this alternate route.
    // ----------------------------------------------------------------
    {
        unsigned char sel = data[0];
        const char *keyword;
        switch (sel % 5) {
            case 0: keyword = "Ka"; break;
            case 1: keyword = "Kd"; break;
            case 2: keyword = "Ks"; break;
            case 3: keyword = "Ke"; break;
            default: keyword = "Tf"; break;
        }

        const uint8_t *payload = data + 1;
        size_t payload_len = size - 1;

        std::string obj;
        obj.reserve(payload_len + 64);
        obj += "mtllib ";
        obj += AI_MEMORYIO_MAGIC_FILENAME;
        obj += "\n";
        obj += keyword;
        obj += " ";
        obj.append(reinterpret_cast<const char *>(payload), payload_len);
        obj += "\n";

        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);
        if (sc) {
            aiReleaseImport(sc);
        }
    }

    return 0;
}