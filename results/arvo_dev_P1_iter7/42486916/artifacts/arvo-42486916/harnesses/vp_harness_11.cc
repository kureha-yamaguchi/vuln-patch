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

using namespace Assimp;

// Build an OBJ container that drives the OBJ-side material path (H5):
// 'usemtl <token>' / face lines before any newmtl/mtllib, plus a
// self-referential 'mtllib' pointing back at the in-memory magic file,
// and the fuzz-controlled payload spliced in. The fuzzer owns the
// material name token, the face indices, and the mtllib target.
static std::string buildObj(const uint8_t *data, size_t size) {
    std::string s;
    // Carve a material-name token from the first bytes (fuzzer-controlled,
    // unclamped: may be empty, huge, contain spaces/newlines once copied).
    size_t tokLen = 0;
    if (size > 0) tokLen = data[0] % (size > 32 ? 32 : size + 1);
    std::string tok;
    for (size_t i = 0; i < tokLen && (1 + i) < size; ++i) {
        char c = (char)data[1 + i];
        if (c == '\n' || c == '\r' || c == '\0') c = 'X';
        tok.push_back(c);
    }
    if (tok.empty()) tok = "undefined";

    // usemtl before any material definition: exercises getMaterialDesc's
    // "no current material" assumption in the OBJ parser (parseFile 'u').
    s += "usemtl ";
    s += tok;
    s += "\n";
    // A face referencing vertices that may not exist yet.
    s += "f 1 2 3\n";
    // Self-referential material library: resolves back to the same
    // MemoryIOSystem buffer, re-parsing this OBJ as MTL.
    s += "mtllib $$$___magic___$$$.obj\n";
    // Append the raw payload so property lines ('d','Ns',...) before any
    // newmtl appear in the re-parsed buffer.
    s.append(reinterpret_cast<const char *>(data), size);
    s += "\n";
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // ---- NEW ROUTE: property-store driven C import entry point ----
    // aiCreatePropertyStore / aiSetImportPropertyInteger /
    // aiImportFileFromMemoryWithProperties(props != NULL) is a call path
    // no accepted harness walks (they pass props=NULL). We disable all
    // post-processing (flags=0) so RemoveRedundantMatsProcess never runs,
    // keeping crashes confined to the OBJ parse/MTL region.
    aiPropertyStore *props = aiCreatePropertyStore();

    // Anchor: feed the PoC bytes to the API exactly as the reference
    // harness does (same buffer, hint "obj", no re-encoding), but through
    // the properties entry point and with flags=0.
    {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            0u,
            "obj",
            props);
        (void)sc;
        aiReleaseImport(sc);
    }

    // ---- EXPLORE: OBJ-side material path (H5) ----
    // Synthesize an OBJ that exercises 'usemtl'/face lines before any
    // material plus a self-referential mtllib, splicing in the fuzz bytes.
    // This drives parseFile's 'u'/'f'/'m' branches and getMaterialDesc,
    // then getMaterialLib -> ObjFileMtlImporter::load on the re-parsed
    // buffer, reaching the region along a different call sequence.
    {
        std::string obj = buildObj(data, size);
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            0u,
            "obj",
            props);

        // Metamorphic oracle: importing the SAME bytes twice through the
        // same property store must agree on whether a scene was produced.
        // A correct parser is deterministic for identical input; a
        // difference (e.g. state leaking across imports via the shared
        // current-material pointer) indicates a real defect no sanitizer
        // flags on its own.
        bool firstNull = (sc == nullptr);
        aiReleaseImport(sc);

        const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            0u,
            "obj",
            props);
        bool secondNull = (sc2 == nullptr);
        aiReleaseImport(sc2);

        if (firstNull != secondNull) {
            fprintf(stderr,
                    "[oracle:obj-import-nondeterministic] same bytes gave "
                    "different scene/null results across repeated imports\n");
            std::abort();
        }
    }

    aiReleasePropertyStore(props);
    return 0;
}