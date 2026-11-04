#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// This harness opens a NEW ROUTE into the ObjFileMtlImporter region.
//
// The recorded PoC reaches ObjFileMtlImporter::getFloatValue indirectly:
//   .obj file -> parseFile -> "mtllib ..." -> getMaterialLib ->
//   ObjFileMtlImporter(buffer) -> load() -> getFloatValue().
//
// The root cause lives entirely inside the MTL parsing: load() does
// ++m_DataIt then dereferences *m_DataIt (and getFloatValue/CopyNextWord
// walk m_DataIt toward m_DataItEnd) without re-validating that the
// iterator still points inside the buffer. Any MTL directive that sits
// flush against the end of the buffer trips the same assumption.
//
// Instead of routing bytes through an .obj "mtllib" directive, we drive
// them DIRECTLY as MTL content by using the ".mtl" hint on the public C
// API aiImportFileFromMemoryWithProperties(). This lands the same raw
// bytes straight into the MTL importer's parsing loop, exercising load()
// / getFloatValue() / getColorRGBA() / getTexture() along a different
// entry path than the .obj -> getMaterialLib indirection.
//
// We also run a second pass through the Importer::ReadFileFromMemory C++
// API with no hint, preserving the original .obj route so mutations of
// the seed PoC still flow down the recorded crash path.

static void run_with_hint(const uint8_t *data, size_t size, const char *hint) {
    aiPropertyStore *props = aiCreatePropertyStore();
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        hint,
        props);
    if (sc) {
        aiReleaseImport(sc);
    }
    aiReleasePropertyStore(props);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Route 1 (NEW): feed the raw bytes directly as MTL content via the
    // ".mtl" hint. This drives ObjFileMtlImporter parsing without needing
    // a valid .obj wrapper + a resolvable material-library filename, so
    // the MTL directives (d / Ns / Ni / Ka / Kd / ...) that sit against
    // the buffer end are parsed directly -> getFloatValue / getColorRGBA.
    run_with_hint(data, size, "mtl");

    // Route 2: same bytes as an OBJ file (the recorded-PoC route), so
    // seed mutations still exercise parseFile -> getMaterialLib ->
    // ObjFileMtlImporter. Use the C++ Importer directly with no hint.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        (void)sc;
    }

    // Route 3: explicit ".obj" hint through the C property API, a third
    // distinct entry configuration into the same region.
    run_with_hint(data, size, "obj");

    aiDetachLogStream(&stream);
    return 0;
}