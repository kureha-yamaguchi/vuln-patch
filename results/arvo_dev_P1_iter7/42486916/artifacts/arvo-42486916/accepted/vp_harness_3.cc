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

// Reach a DIFFERENT public entry point than the reference harness:
// aiImportFileFromMemoryWithProperties (C API, cimport.h), which internally
// calls Importer::ReadFileFromMemory. This opens the route via
// MemoryIOSystem + aiPropertyStore, not previously exercised.
#include <assimp/cfileio.h>

using namespace Assimp;

// H3: ObjFileMtlImporter::load() texture branch.
// Build an OBJ buffer whose first MTL-relevant line (before any newmtl/usemtl)
// is a texture directive ('map_Kd ...' / 'disp ...' / 'bump ...' / 'refl ...'),
// and whose mtllib points at the self-referential MemoryIO magic name so the
// same buffer is re-parsed as MTL with m_pCurrentMaterial still nullptr.
//
// getTexture() then writes through the NULL material: same root cause as the
// recorded 'd 6' float crash, different sink.

static const char *kMagic = "$$$___magic___$$$";

// Selector of the leading texture directive the fuzzer gets to steer.
static const char *kTexLines[] = {
    "map_Kd ",
    "map_Ka ",
    "map_Ks ",
    "map_d ",
    "map_bump ",
    "disp ",
    "bump ",
    "refl ",
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise logging once (mirror reference harness setup).
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 1) {
        return 0;
    }

    // Carve a selector byte (controls which texture branch is taken first),
    // then treat the rest as the fuzzer-owned texture-name token.
    const uint8_t selector = data[0];
    const char *texDirective = kTexLines[selector % (sizeof(kTexLines) / sizeof(kTexLines[0]))];

    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the self-referential OBJ container in the harness.
    //   <texDirective><fuzz-token>\n
    //   mtllib $$$___magic___$$$\n
    // The first line is an MTL texture directive with no preceding newmtl,
    // so when this same buffer is re-parsed as the referenced material library
    // m_pCurrentMaterial is still nullptr.
    std::string obj;
    obj.reserve(payloadLen + 64);
    obj += texDirective;
    // Splice fuzz bytes as the texture-name token. Copy raw bytes (may contain
    // NULs / arbitrary content) so the fuzzer owns the token fully.
    obj.append(reinterpret_cast<const char *>(payload), payloadLen);
    obj += '\n';
    obj += "mtllib ";
    obj += kMagic;
    obj += '\n';

    // Drive through the C public entry point (new route): this constructs a
    // MemoryIOSystem over our buffer and calls Importer::ReadFileFromMemory,
    // which resolves 'mtllib $$$___magic___$$$' back to the same buffer,
    // handing it to ObjFileMtlImporter -> load() -> getTexture().
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(),
        static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    if (sc) {
        aiReleaseImport(sc);
    }

    return 0;
}