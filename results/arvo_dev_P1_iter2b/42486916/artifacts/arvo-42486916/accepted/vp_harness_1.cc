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

// Sibling-bug probe for the ObjFileMtlImporter::getFloatValue / load() region.
//
// Root cause: ObjFileMtlImporter::load() dereferences and advances m_DataIt
// (e.g. ++m_DataIt after matching 'd','N','n','T','K'...) without re-checking
// against m_DataItEnd, so a buffer that ends right after a directive key lets
// getFloatValue()/getColorRGBA()/getTexture() walk past the end of the vector.
// The same unguarded cursor walk is shared by the whole MTL parse switch.
//
// To reach this region through the public API we must get the OBJ importer to
// (a) parse an OBJ body containing a "mtllib <name>" directive, and (b) open
// the referenced material file. The MemoryIOSystem used by ReadFileFromMemory
// only knows one file, so the mtllib reference resolves via the fallback path:
// originalObjFileName with its last 3 chars replaced by "mtl". By handing the
// fuzzer a hint of "obj" we force selection of the OBJ importer and keep the
// PoC's bytes-to-API mapping intact (the PoC already contains the mtllib line).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep logging wired up exactly like the reference target so behaviour and
    // any diagnostic paths match the environment the PoC was shaped for.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    {
        // Anchor route: feed the raw bytes straight through, no hint, exactly
        // as the reference harness does. This preserves the recorded PoC as a
        // valid seed and lets the generic importer selection reach the OBJ
        // parser -> getMaterialLib -> ObjFileMtlImporter -> load chain.
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    {
        // Diverge: force the OBJ importer explicitly via an "obj" hint so the
        // MTL path is exercised deterministically even when the magic-byte
        // heuristics would otherwise route elsewhere. Same bytes, same mapping,
        // different entry decision into the identical touched region.
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, "obj");
    }

    {
        // Second divergence: run with no post-processing at all. The crash is
        // in the parse stage (constructor of ObjFileParser), so stripping the
        // post-process pipeline keeps the route into getFloatValue intact while
        // removing any masking that later passes might introduce. Re-entrant
        // use of a fresh Importer also probes repeated setup/teardown of the
        // MemoryIOSystem around the same cursor-walk logic.
        Importer importer;
        importer.ReadFileFromMemory(data, size, 0u, "obj");
    }

    aiDetachLogStream(&stream);
    return 0;
}