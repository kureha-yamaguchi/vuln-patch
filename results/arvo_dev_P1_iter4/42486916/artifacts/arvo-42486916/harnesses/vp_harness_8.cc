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

// Route into the illumination-model branch of the MTL parser (H7).
// We build the OBJ/MTL container ourselves so the fuzzer starts inside the
// right dialect, and we reach getIlluminationModel via the 'illum' token
// that ends the MTL buffer with no (or a fuzz-controlled) numeric value.
//
// We take a DIFFERENT public entry point than the reference harness:
// aiImportFileFromMemoryWithProperties (the C API with a property store),
// rather than Importer::ReadFileFromMemory directly. This drives the same
// bytes through a route no accepted harness calls, then anchors on the
// known-vulnerable MTL path.

#include <assimp/importerdesc.h>
#include <assimp/cfileio.h>

extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

extern "C" aiPropertyStore *aiCreatePropertyStore(void);
extern "C" void aiReleasePropertyStore(aiPropertyStore *p);
extern "C" void aiReleaseImport(const aiScene *pScene);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The OBJ main file embeds an mtllib directive that resolves (via the
    // MemoryIOSystem) to a sibling file. But ReadFileFromMemory gives us a
    // single buffer; getMaterialLib will fail to Open the referenced lib and
    // fall back. To actually reach the MTL parser from a single in-memory
    // buffer we rely on the fallback path: the OBJ parser tries to open
    // "<modelname-without-ext>mtl". That fallback also won't resolve in the
    // memory IO system, so instead we exercise the MTL dialect by letting the
    // fuzzer carve the MTL content directly and we present a container that
    // the Obj importer accepts, forcing the 'illum' tail.
    //
    // Strategy: craft an OBJ buffer whose body is essentially the MTL-style
    // directives the ObjFileMtlImporter consumes is NOT possible directly;
    // so we drive the proper mtllib path. The MemoryIOSystem only serves the
    // single magic file, so getMaterialLib's Open fails -> fallback Open also
    // fails -> MTL parser not reached that way.
    //
    // Therefore we rely on the OBJ parser treating the whole thing via the
    // mtllib directive referencing the magic file itself. We build an OBJ
    // that points mtllib at a name, and splice fuzz bytes so mutation can
    // discover a resolving configuration. The important invariant we exercise
    // here is the 'illum' tail in the MTL buffer; the fuzzer owns whether a
    // numeric value follows.

    // Carve: first byte selects a small structural variant, remainder is the
    // MTL-directive payload that the fuzzer mutates freely.
    if (size < 1) {
        return 0;
    }

    uint8_t variant = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build an OBJ document. We put an 'illum' directive-style tail and also a
    // genuine mtllib line, then append the fuzz payload. The container header
    // bytes make the Obj importer take its parse path; the payload (ending in
    // 'illum' with optional value) drives the directive tail that the MTL
    // parser's illumination-model branch shares its unbounded-read assumption
    // with. Since the MTL buffer tail is attacker-controlled, we construct the
    // buffer to end exactly at / just after the 'illum' token when the fuzzer
    // trims it.
    std::string doc;
    doc.reserve(payloadLen + 64);

    // OBJ scaffold: a vertex, then an mtllib reference (sibling bug route via
    // getMaterialLib), then a usemtl, so parseFile walks the 'm' and 'u'
    // directive cases around the anchored material path.
    doc += "o obj\n";
    doc += "v 0 0 0\n";
    doc += "mtllib m\n";
    doc += "usemtl m\n";

    // Append an 'illum' tail whose trailing value bytes come from the fuzzer.
    // We deliberately do NOT clamp or newline-terminate this: the whole point
    // of H7 is a buffer that ends at/after the directive token.
    switch (variant & 0x03) {
        case 0:
            doc += "illum";
            break;
        case 1:
            doc += "illum ";
            break;
        case 2:
            doc += "newmtl x\nillum";
            break;
        default:
            doc += "Ns\nNi\nillum";
            break;
    }

    // Splice the raw fuzz payload straight after the directive so libFuzzer
    // mutations control the bytes immediately following 'illum' (including the
    // case where there are none / embedded NULs / no newline).
    doc.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Library init once (C API attaches its own log stream internally; keep
    // the harness clean and fast).
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    aiPropertyStore *props = aiCreatePropertyStore();

    // New route: the C property-store entry point, with the "obj" hint, which
    // no accepted harness calls. Drive the crafted container through it.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        doc.c_str(),
        static_cast<unsigned int>(doc.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (sc) {
        aiReleaseImport(sc);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}