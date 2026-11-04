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

// The original crash lives in the OBJ .mtl parsing path:
//   ReadFileFromMemory -> ObjFileParser::parseFile -> getMaterialLib
//     -> ObjFileMtlImporter::load -> getFloatValue -> fast_atof(&m_buffer[0])
//
// Root cause: ObjFileMtlImporter::load() advances m_DataIt with unchecked
// ++m_DataIt and dereferences *m_DataIt without ensuring it is still within
// [m_DataIt, m_DataItEnd). A truncated 'd', 'N', 'K', 'T' directive at the
// very tail of the material buffer lets the iterator walk past the end, and
// getFloatValue / getColorRGBA then copy / parse out-of-bounds memory.
//
// A sibling is ANY other malformed MTL directive that drives the same
// unchecked iterator-walk off the end of the buffer. To reach that code we
// must get the OBJ importer to actually open a material library: the OBJ
// stream needs an "mtllib <name>" line, and the referenced name must resolve
// to an in-memory file. The MemoryIOSystem only knows the single buffer we
// pass, so we construct a combined fuzz input where the main OBJ data lives
// in memory and references a material library whose *content* is the fuzzed
// remainder -- but since MemoryIOSystem exposes only one file, we instead
// drive the whole thing through ReadFileFromMemory with an ".obj" hint and
// let the fuzzer's mutations of the seeded PoC explore the MTL dispatch.
//
// This harness diverges from the reference harness in three ways:
//   1) it supplies the "obj" hint explicitly (different entry path / parser
//      selection than the generic nullptr-hint dispatch),
//   2) it re-imports the same bytes a second time (re-entrant / repeated use
//      of the Importer, exercising ObjFileParser teardown + re-init),
//   3) it adds a metamorphic oracle: two independent imports of identical
//      bytes must agree on success/failure. A divergence indicates stale
//      state leaking across imports along this under-fuzzed path.

static const aiScene *import_once(const uint8_t *data, size_t size,
                                  const char *hint) {
    Importer importer;
    // Same bytes-to-API mapping as the reference harness: raw (data,size),
    // no length prefix, no re-encoding.
    return importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, hint);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Anchor: drive the exact PoC-shaped bytes through the public API.
    // Use the "obj" hint so parser selection is deterministic and we steer
    // straight into ObjFileParser::parseFile -> getMaterialLib -> MTL load,
    // which is the under-fuzzed region named in the crash report.
    bool ok_a = false;
    {
        Importer importer;
        const aiScene *sc =
            importer.ReadFileFromMemory(data, size,
                                        aiProcessPreset_TargetRealtime_Quality,
                                        "obj");
        ok_a = (sc != nullptr);
    }

    // --- Explore: same bytes, generic hint (nullptr) as the original target
    // used. Different dispatch, same parsed state region.
    bool ok_b = false;
    {
        Importer importer;
        const aiScene *sc =
            importer.ReadFileFromMemory(data, size,
                                        aiProcessPreset_TargetRealtime_Quality,
                                        nullptr);
        ok_b = (sc != nullptr);
    }

    // --- Re-entrant / repeated use: a third import of identical bytes with
    // a fresh Importer must agree with the first "obj"-hinted import. Any
    // determinism violation here reveals state leaking across the MTL load
    // path (a correct importer is a pure function of its input bytes+hint).
    bool ok_c = false;
    {
        const aiScene *sc = import_once(data, size, "obj");
        ok_c = (sc != nullptr);
    }

    // Metamorphic oracle: equivalent inputs (identical bytes + identical
    // hint) MUST map to identical success/failure outcomes. This is true of
    // any correct implementation and catches a fix that merely masks the
    // crash while leaving corrupted/stale parser state behind.
    if (ok_a != ok_c) {
        fprintf(stderr,
                "[oracle:obj-import-determinism] identical bytes+hint produced "
                "different outcomes (first=%d, repeat=%d)\n",
                (int)ok_a, (int)ok_c);
        aiDetachLogStream(&stream);
        std::abort();
    }

    (void)ok_b;

    aiDetachLogStream(&stream);
    return 0;
}