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

// Reach deeper OBJ/MTL code paths than the generic harness:
// we exercise the public C API aiImportFileFromMemoryWithProperties (a
// sibling entry point into the same ObjFileImporter/ObjFileParser/
// ObjFileMtlImporter call graph that the crash lives in), and we also
// drive the C++ Importer::ReadFileFromMemory anchor. Both routes end up
// in getMaterialLib -> ObjFileMtlImporter::load -> getFloatValue, which
// is where the SEGV occurs: load() does `++m_DataIt` and then immediately
// dereferences `*m_DataIt` (and getFloatValue calls CopyNextWord on a
// possibly-exhausted iterator) with no bounds check against m_DataItEnd.
//
// The root cause: the MTL mini-parser advances its iterator past the end
// of the buffer when a directive token sits at the very end of the
// material buffer (e.g. a line like "d" / "Ns" / "Ni" with no value and
// no trailing newline). The same assumption is violated by many other
// directive bytes, so we fan the fuzzer out across them.
//
// Oracle: the import should either succeed or fail cleanly (return null /
// set an error string) — it must never read out of bounds. Since ASAN
// catches the OOB directly, we additionally add a metamorphic stability
// check: importing the same bytes twice through the same Importer must
// yield a consistent success/failure verdict. A divergence signals state
// that leaked across imports (createMaterial / material-lib reentry),
// which is exactly the under-fuzzed region named in the call graph.

extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

static bool importVerdict_C(const uint8_t *data, size_t size, const char *hint) {
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        hint, nullptr);
    bool ok = (sc != nullptr);
    if (sc) {
        aiReleaseImport(sc);
    }
    return ok;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Drive the sibling public C entry point with a forced ".obj" hint.
    // This routes the exact same bytes into the OBJ parser (and from there,
    // on an "mtllib ..." directive, into ObjFileMtlImporter) through a
    // different top-level API than the reference harness uses. On the fixed
    // build this returns cleanly and lets the fuzzer explore from here.
    bool c_obj = importVerdict_C(data, size, "obj");

    // Also push it through with no hint (content sniffing) and an explicit
    // ".mtl" hint, so mutations that start looking like a material file get
    // fed straight to the MTL directive switch too.
    (void)importVerdict_C(data, size, "");
    (void)importVerdict_C(data, size, "mtl");

    // ---- ANCHOR ----------------------------------------------------------
    // Reproduce the original byte-to-API mapping: raw (data,size) into
    // Importer::ReadFileFromMemory with a null hint, matching the PoC seed.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        bool cpp_null = (sc != nullptr);

        // ---- METAMORPHIC / STATE-LEAK ORACLE -----------------------------
        // Re-import the identical bytes through the SAME Importer instance.
        // A correct implementation is deterministic: the second read of the
        // very same buffer must agree with the first on success/failure.
        // ReadFileFromMemory resets state each call, so a mismatch means
        // material-lib / createMaterial state survived across imports.
        const aiScene *sc2 = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        bool cpp_null2 = (sc2 != nullptr);

        if (cpp_null != cpp_null2) {
            fprintf(stderr,
                "[oracle:obj-import-nondeterminism] same bytes gave "
                "different success verdict across repeated imports on one "
                "Importer (%d then %d)\n",
                (int)cpp_null, (int)cpp_null2);
            aiDetachLogStream(&stream);
            std::abort();
        }

        // Cross-check the C API ".obj" verdict against the C++ verdict for
        // the same bytes+parser; the OBJ loader is selected the same way in
        // both, so they should agree on reach-ability of a valid scene.
        if (c_obj != cpp_null) {
            // Only a weak signal (content sniffing vs forced hint can
            // legitimately differ), so do not abort — just note it.
            fprintf(stderr,
                "[note] c-api(obj)=%d cpp(nohint)=%d\n",
                (int)c_obj, (int)cpp_null);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}