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
#include <assimp/config.h>

// Public C API entry points (declared in cimport.h) that no accepted
// harness drives for this region.
extern "C" {
const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);
}

using namespace Assimp;

// Build an OBJ container in the harness that forces parseFile down the
// 'm' -> "mtllib" -> getMaterialLib() branch. The mtllib name token is
// carved from the fuzz bytes so the fuzzer owns which (possibly
// degenerate / self-referential) material buffer the MemoryIOSystem
// fallback feeds into ObjFileMtlImporter via the ALLOW_EMPTY path.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // First byte selects how the OBJ body is assembled around the fuzz
    // payload; everything else is payload that becomes the mtllib name
    // and/or trailing OBJ bytes. This keeps the recorded PoC's
    // bytes-to-API mapping intact (the raw bytes still flow through the
    // importer as file content) while splicing them into the mtllib
    // directive that reaches getMaterialLib.
    const uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Assemble an OBJ document. We guarantee the parser takes the
    // 'mtllib' branch by emitting a well-formed directive line, then
    // append the raw fuzz payload so the memory-IO name resolution and
    // any trailing directives are driven by mutated bytes.
    std::string obj;
    obj.reserve(payloadLen + 64);

    // A minimal vertex so the OBJ passes the ObjMinSize gate and exercises
    // parseFile's 'v' path before the material library is parsed.
    obj += "v 0 0 0\n";

    // The mtllib directive. Splice fuzz bytes into the name token so the
    // fallback material buffer handed to ObjFileMtlImporter is degenerate
    // / fuzzer-controlled (H7: empty/degenerate material buffer).
    obj += "mtllib ";
    // Carve a name token from the payload (printable-ish, no newline),
    // but give the fuzzer the full byte range inside it.
    size_t nameLen = 0;
    while (nameLen < payloadLen && nameLen < 40) {
        char c = (char)payload[nameLen];
        if (c == '\n' || c == '\r' || c == '\0') {
            break;
        }
        obj += c;
        ++nameLen;
    }
    obj += "\n";

    // The rest of the payload becomes trailing OBJ bytes verbatim so that
    // mutations can also drive other parseFile branches after the mtllib
    // line, and so the MemoryIOSystem's own buffer (the whole OBJ) is the
    // degenerate material content when the mtllib name resolves back to
    // the in-memory magic file.
    if (nameLen < payloadLen) {
        obj.append((const char *)(payload + nameLen), payloadLen - nameLen);
    }

    // Also emit a self-referential mtllib variant on some selector values:
    // point the mtllib at the in-memory magic filename so the fallback
    // feeds the entire OBJ buffer back into the mtl parser as material
    // content -- a distinct way to reach getMaterialLib's buffer build.
    if (sel & 0x01) {
        obj += "\nmtllib AICDIKLIME_OWdDus3DSaw.obj\n";
    }

    // New route: aiImportFileFromMemoryWithProperties with a property
    // store that disables the RemoveRedundantMaterials post stage (the
    // unrelated ABRT subsystem) and strips heavy post-processing, so any
    // crash we surface comes from the Obj/mtl parser region itself.
    aiPropertyStore *props = aiCreatePropertyStore();
    if (props == nullptr) {
        return 0;
    }

    // Keep the post-processing light to steer away from the unrelated
    // assertion stage while still forcing material resolution.
    aiSetImportPropertyInteger(props, AI_CONFIG_PP_RRM_EXCLUDE_LIST, 0);

    unsigned int flags = 0u; // no post-processing: isolate the parser region

    const aiScene *sc = nullptr;
    try {
        sc = aiImportFileFromMemoryWithProperties(
            obj.data(), (unsigned int)obj.size(), flags, "obj", props);
    } catch (...) {
        aiReleasePropertyStore(props);
        return 0;
    }

    // Oracle: the OBJ importer must be internally consistent after a
    // mtllib directive -- if it returns a scene, the material count and
    // the material array pointer must agree (a relation true of any
    // correct implementation). A scene with mNumMaterials > 0 but a null
    // mMaterials pointer would be a silent corruption the parser produced
    // while building materials from the (degenerate) mtl buffer.
    if (sc != nullptr) {
        if (sc->mNumMaterials > 0 && sc->mMaterials == nullptr) {
            fprintf(stderr,
                    "[oracle:obj-mtl-count] mNumMaterials=%u but mMaterials==null\n",
                    sc->mNumMaterials);
            std::abort();
        }
        if (sc->mNumMaterials == 0 && sc->mMaterials != nullptr) {
            // Also inconsistent: nonnull array with zero count.
            fprintf(stderr,
                    "[oracle:obj-mtl-count] mNumMaterials==0 but mMaterials!=null\n");
            std::abort();
        }
        // Each advertised material slot must be a non-null pointer.
        for (unsigned int i = 0; i < sc->mNumMaterials; ++i) {
            if (sc->mMaterials[i] == nullptr) {
                fprintf(stderr,
                        "[oracle:obj-mtl-slot] material slot %u is null\n", i);
                std::abort();
            }
        }
    }

    if (sc != nullptr) {
        aiReleaseImport(sc);
    }
    aiReleasePropertyStore(props);
    return 0;
}