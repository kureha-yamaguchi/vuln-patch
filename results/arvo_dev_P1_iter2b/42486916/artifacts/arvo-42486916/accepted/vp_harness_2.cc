#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Project headers known to resolve in this project's OSS-Fuzz build.
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// aiImportFileFromMemoryWithProperties / property store are declared in cimport.h
// (public C API). We steer in through this entry point instead of the C++
// Importer::ReadFileFromMemory used by the reference harness, opening a new
// route into ObjFileParser::parseFile -> getMaterialLib -> ObjFileMtlImporter.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a non-empty buffer; ReadFileFromMemory/aiImportFileFromMemory both
    // reject empty input, and the OBJ importer requires a minimum size.
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Property store is a distinct public object the reference harness never
    // constructs; create one and route the import through the property-aware
    // C entry point. This exercises aiImportFileFromMemoryWithProperties and
    // the MemoryIOSystem path with an explicit OBJ hint.
    aiPropertyStore *props = aiCreatePropertyStore();

    // Anchor: pass (data, size) VERBATIM as the in-memory file contents, exactly
    // as the reference harness does for ReadFileFromMemory. No length prefix,
    // no re-encoding. The hint "obj" forces the OBJ importer so the recorded
    // PoC (which relies on OBJ 'mtllib' parsing) drives straight into the
    // ObjFileMtlImporter::getFloatValue region.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (sc != nullptr) {
        aiReleaseImport(sc);
    }

    if (props != nullptr) {
        aiReleasePropertyStore(props);
    }

    aiDetachLogStream(&stream);

    return 0;
}