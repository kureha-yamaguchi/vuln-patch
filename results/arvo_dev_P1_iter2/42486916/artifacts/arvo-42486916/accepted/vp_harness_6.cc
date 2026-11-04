#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// C API property-store entry points (public, declared in cimport.h)
// aiCreatePropertyStore / aiSetImportPropertyInteger / aiReleasePropertyStore
// aiImportFileFromMemoryWithProperties

using namespace Assimp;

// Build an OBJ wrapper whose mtllib directive forces the fallback-material
// path and also feed a second, independent import of the same bytes as a raw
// ".mtl" hint so the MTL parser (getFloatValue / CopyNextWord) is driven
// directly, not only through the obj->mtllib chain.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Route 1: drive the fuzzed bytes directly through the MTL parser ---
    // Provide the raw bytes with a ".mtl" hint. Depending on registered
    // importers this may route through the OBJ/MTL text path; either way it
    // exercises a different hint/extension dispatch than the anchored path.
    {
        aiPropertyStore *props = aiCreatePropertyStore();
        if (props != nullptr) {
            // Flip a couple of OBJ-related import properties to steer option
            // paths that no accepted harness touches.
            aiSetImportPropertyInteger(props, "IMPORT_NO_SKELETON_MESHES", 1);
            aiSetImportPropertyInteger(props, "PP_PTV_KEEP_HIERARCHY", 1);

            const aiScene *sc1 = aiImportFileFromMemoryWithProperties(
                reinterpret_cast<const char *>(data),
                static_cast<unsigned int>(size),
                aiProcessPreset_TargetRealtime_Quality,
                "mtl",
                props);
            if (sc1 != nullptr) {
                aiReleaseImport(sc1);
            }
            aiReleasePropertyStore(props);
        }
    }

    // --- Route 2: construct a synthetic OBJ that references an inline MTL ---
    // We build an OBJ buffer whose body embeds the fuzzed bytes as material
    // definition lines after an "mtllib" directive context, then import it as
    // ".obj". This drives getMaterialLib()/MTL parsing with a payload the
    // fuzzer can mutate independently of the first route.
    {
        // Compose: a minimal obj preamble, then the raw bytes interpreted as
        // material directive lines. Keep bytes-to-API mapping faithful: the
        // fuzzed payload is copied verbatim into the material section.
        static const char kPreamble[] =
            "mtllib $$$___magic___$$$\n"
            "usemtl x\n"
            "newmtl x\n";
        const size_t preLen = sizeof(kPreamble) - 1;

        size_t total = preLen + size;
        char *buf = static_cast<char *>(std::malloc(total + 1));
        if (buf != nullptr) {
            std::memcpy(buf, kPreamble, preLen);
            std::memcpy(buf + preLen, data, size);
            buf[total] = '\0';

            Importer importer;
            const aiScene *sc2 = importer.ReadFileFromMemory(
                buf, total,
                aiProcessPreset_TargetRealtime_Quality,
                "obj");
            (void)sc2; // Importer owns the scene; freed on destruction.

            std::free(buf);
        }
    }

    // --- Route 3 (anchor): drive the original PoC shape through the normal
    // entry so mutations of the seed still reach getFloatValue the known way,
    // but only after the new routes above have executed on the fixed build. ---
    {
        Importer importer;
        const aiScene *sc3 = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        (void)sc3;
    }

    aiDetachLogStream(&stream);
    return 0;
}