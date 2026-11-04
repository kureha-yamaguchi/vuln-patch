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

// Root cause: ObjFileMtlImporter::getFloatValue (and the whole mtl parsing
// chain reached via "mtllib") advances m_DataIt past m_DataItEnd without
// re-checking the end iterator after ++m_DataIt in load(). A truncated or
// adversarial .mtl buffer (reached through an .obj that references it via
// "mtllib") lets the parser dereference/scan past the end of the buffer.
//
// The reference harness drives ReadFileFromMemory with pHint == nullptr,
// which leaves the format to detection. To reliably reach the OBJ loader and
// then the MTL sub-importer, we feed the fuzzed bytes as the file contents and
// provide the ".obj" hint, so the same bytes exercise the Obj -> Mtl path.
//
// We keep the PoC's bytes-to-API mapping (raw (data,size) as the in-memory
// file) and EXPLORE by driving the same input through several hint / post-
// process combinations, opening the under-fuzzed Obj/Mtl route.

static void runOnce(const uint8_t *data, size_t size, const char *hint,
                    unsigned int flags) {
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, flags, hint);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Anchor: same mapping as the reference harness (nullptr hint => detection).
    runOnce(data, size, nullptr, aiProcessPreset_TargetRealtime_Quality);

    // Explore: force the OBJ importer directly so the "mtllib" directive in the
    // fuzzed bytes drives ObjFileParser::getMaterialLib -> ObjFileMtlImporter,
    // the under-fuzzed region named in the crash report.
    runOnce(data, size, "obj", aiProcessPreset_TargetRealtime_Quality);

    // Explore: a different post-process preset, which changes downstream
    // handling but still parses the same (possibly truncated) mtl buffer.
    runOnce(data, size, "obj", aiProcess_ValidateDataStructure);

    // Explore: no post-processing at all, isolating the parse path.
    runOnce(data, size, "obj", 0u);

    // Explore: hand the raw bytes to the Mtl path via an obj whose mtllib
    // content equals the input — reuse the same bytes through detection too.
    runOnce(data, size, "mtl", 0u);

    aiDetachLogStream(&stream);
    return 0;
}