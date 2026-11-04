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

// Route-in sibling entry point NOT used by accepted harnesses:
//   aiImportFileFromMemoryWithProperties
#include <assimp/cexport.h>

using namespace Assimp;

// H4: Assimp::ObjFileMtlImporter::getIlluminationModel
//
// Root cause: the MTL parser advances m_DataIt past a one-char match and then
// reads from it (getNextToken / getFloatValue / fast_atof) without re-checking
// against m_DataItEnd. The 'i' (illum) branch calls getNextToken then
// getIlluminationModel on an iterator that may already sit at/after the buffer
// end when the material line ends right after 'illum'.
//
// Container built here: an OBJ file that references an external mtllib. We
// register BOTH the OBJ and the referenced .mtl in a MemoryIOSystem via the
// aiImportFileFromMemoryWithProperties route. But MemoryIOSystem resolves only
// the single in-memory buffer; so instead we embed the MTL content directly by
// making the OBJ parser read the fallback material file. The most reliable
// in-memory route the library actually supports is: feed a single buffer whose
// hint is "obj"; the mtllib referenced file will fail to open and the parser
// falls through. To actually exercise the MTL parser we must present the MTL
// bytes as the imported buffer itself through the OBJ->mtl path.
//
// Practical approach matching the PoC's working route: the recorded PoC is a
// single OBJ buffer containing an 'mtllib' directive. The MemoryIOSystem will
// fail to find the external file; however assimp retries a fallback name
// derived from the OBJ filename. We cannot easily satisfy that in pure memory,
// so to robustly reach the MTL parser we instead drive the ".mtl" dialect
// directly: feed the crafted material bytes with the "mtl" hint so assimp's
// OBJ/MTL handling parses them. If that dialect is not independently
// registered, we also keep the OBJ+mtllib shape so the anchor route still
// works for the seed PoC.

static void init_once() {
    static bool done = false;
    if (!done) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    // Carve: use the first byte to decide trailing-tail length of the 'illum'
    // keyword, and give libFuzzer the whole remainder as material-line bytes.
    // We explicitly aim the controlled bytes at the 'i'/illum branch so that
    // getIlluminationModel sees a truncated / degenerate token.

    // Build a material (.mtl) buffer that forces the 'i' (illum) branch at the
    // very end of the buffer, with fuzzer-controlled tail.
    std::string mtl;
    mtl += "newmtl m\n";       // createMaterial via 'n'/"newmtl"
    mtl += "illum";            // 'i' branch; token reader runs right here

    // Append fuzzer-controlled tail AFTER 'illum' with no guaranteed newline.
    // The fuzzer owns whether a value / newline / nothing follows the keyword.
    if (size > 0) {
        mtl.append(reinterpret_cast<const char *>(data), size);
    }

    // Also build an OBJ container that references an external material library,
    // preserving the anchor PoC's bytes-to-API mapping for the seed. The OBJ
    // buffer carries the same fuzz bytes so mutation explores the OBJ side too.
    std::string obj;
    obj += "mtllib fuzz.mtl\n";
    obj += "v 0 0 0\n";
    obj += "illum";
    if (size > 0) {
        obj.append(reinterpret_cast<const char *>(data), size);
    }

    // Route 1 (NEW route): drive the crafted material bytes through the
    // aiImportFileFromMemoryWithProperties C entry point with the "mtl" hint.
    // This is a sibling public API that no accepted harness calls.
    try {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            mtl.c_str(),
            static_cast<unsigned int>(mtl.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "mtl",
            nullptr);
        (void)sc;
    } catch (...) {
        return 0;
    }

    // Route 2: the OBJ container through the same sibling C API with "obj" hint,
    // so the OBJ parser's 'mtllib' handling and the mtl sub-parser are driven.
    try {
        const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
            obj.c_str(),
            static_cast<unsigned int>(obj.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);
        (void)sc2;
    } catch (...) {
        return 0;
    }

    // Route 3 (anchor): preserve the exact reference-harness mapping so the
    // recorded PoC remains a valid seed and reaches the known MTL load path.
    try {
        Importer importer;
        const aiScene *sc3 = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        (void)sc3;
    } catch (...) {
        return 0;
    }

    return 0;
}