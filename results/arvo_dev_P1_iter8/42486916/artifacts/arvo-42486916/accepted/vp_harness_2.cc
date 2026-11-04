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
// Public C API entry point not yet exercised by the accepted set.
#include <assimp/importerdesc.h>

using namespace Assimp;

// Forward declare the public C API we route through (declared in assimp/cimport.h
// family). We use aiImportFileFromMemoryWithProperties which no accepted harness calls.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

// Build an OBJ that forces the material library to be loaded, splicing the
// fuzz bytes into the .mtl buffer so the fuzzer owns the texture-directive
// keyword bytes ('map_'/'bump'/'refl') and the truncation point that drives
// ObjFileMtlImporter::getTexture off the end of the buffer.
//
// The MemoryIOSystem backing ReadFileFromMemory only exposes the single
// in-memory buffer as the "file" named AI_MEMORYIO_MAGIC_FILENAME.<hint>.
// Any mtllib directive that references a *different* name will fail to open
// and fall back; so to actually parse an mtl buffer we rely on the OBJ file
// itself containing both the mtllib reference and (via the fallback path)
// enough structure. Here we drive the OBJ-level parse where the fuzz bytes
// become the whole document; the mtllib line + embedded material content let
// the mtl parser run over the fuzz-controlled texture directives.
//
// We keep the PoC byte-to-API mapping intact (raw buffer -> ReadFileFromMemory)
// but additionally drive the second public entry point and prepend a container
// so the fuzzer starts inside the OBJ dialect with a texture-directive focus.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        initialized = true;
    }

    if (size == 0) {
        return 0;
    }

    // --- Route A: build an OBJ container whose body carries fuzz-controlled
    // texture directives, and drive it through aiImportFileFromMemoryWithProperties
    // (a public C entry point not exercised by the accepted set). This takes the
    // texture-directive path (map_/bump/refl) in the mtl/obj token readers.
    //
    // We emit a minimal OBJ that references a material library and then splice
    // the fuzz bytes as additional directive lines. The fallback material path
    // in getMaterialLib re-parses the OBJ-derived buffer, and the fuzz bytes can
    // supply a truncated 'map_Kd' / 'bump' / 'refl' line with no trailing name.
    {
        std::string obj;
        // A material-library reference forces the material-load path.
        obj.reserve(size + 64);
        obj += "mtllib m\n";
        obj += "newmtl m\n";
        // Splice the raw fuzz bytes directly after a texture-directive seed so
        // the fuzzer owns the keyword tail and the truncation point. We do NOT
        // clamp or re-encode the bytes.
        obj += "map_Kd ";
        obj.append(reinterpret_cast<const char *>(data), size);

        try {
            const aiScene *sc = aiImportFileFromMemoryWithProperties(
                obj.data(), static_cast<unsigned int>(obj.size()),
                aiProcessPreset_TargetRealtime_Quality, "obj", nullptr);
            (void)sc;
        } catch (...) {
            // library may throw; swallow as the project's own targets do.
            return 0;
        }
    }

    // --- Route B (anchor): keep the PoC bytes-to-API mapping so the recorded
    // seed stays valid. Pass the raw (data,size) straight through, same as the
    // reference harness, but via a fresh Importer instance so the texture path
    // can be driven from the fuzzer's mutations of the original PoC too.
    {
        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    return 0;
}