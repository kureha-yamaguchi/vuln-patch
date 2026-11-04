#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// C API entry points (declared in assimp/cimport.h)
// const aiScene *aiImportFileFromMemoryWithProperties(
//     const char *pBuffer, unsigned int pLength, unsigned int pFlags,
//     const char *pHint, const aiPropertyStore *props);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Create a property store so we route in through the properties-aware
    // C entry point (code/Common/Assimp.cpp:219) -- a distinct path into the
    // same ObjFileParser::getMaterialLib -> ObjFileMtlImporter::load ->
    // getFloatValue region, not exercised by the existing harnesses.
    aiPropertyStore *props = aiCreatePropertyStore();

    // Feed the fuzzed bytes verbatim as the in-memory file buffer. We hint the
    // OBJ loader so the 'mtllib' directive in the PoC drives us into the
    // material-library parser (the touched region). The bytes-to-API mapping
    // matches the reference harness: raw (data,size) as the memory buffer.
    const char *hint = "obj";

    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        hint,
        props);

    if (sc != nullptr) {
        aiReleaseImport(sc);
    }

    // Second route: let the loader auto-detect the format from the same bytes
    // (empty hint), exercising content detection into the same region without
    // the explicit obj hint. This drives the same input through a sibling
    // selection path before returning.
    const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        0u,
        "",
        props);

    if (sc2 != nullptr) {
        aiReleaseImport(sc2);
    }

    if (props != nullptr) {
        aiReleasePropertyStore(props);
    }

    aiDetachLogStream(&stream);
    return 0;
}