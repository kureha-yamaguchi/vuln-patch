#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Assimp;

// H5: drive Assimp::ObjFileParser::getMaterialLib via the OBJ main-parser path.
//
// Route distinction from earlier harnesses:
//   - uses the C entry point aiImportFileFromMemoryWithProperties (uncovered route-in)
//     instead of the C++ Importer::ReadFileFromMemory used by the reference harness
//     and prior accepted harnesses;
//   - builds the OBJ container in-harness so the parser takes the 'm' -> "mtllib"
//     branch (getMaterialLib) deterministically, then splices fuzz bytes into the
//     material-library name AND the body lines that the OBJ parser walks with bare
//     ++m_DataIt / *m_DataIt. The same no-end-check assumption on the primary OBJ
//     buffer tail that getMaterialLib relies on is exercised here.
//
// We hand the whole range to libFuzzer for the controlling fields (the mtllib name
// and trailing directive bytes) and never clamp them to "safe" values.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few bytes to carve controlling fields.
    if (size < 2) {
        return 0;
    }

    // Carve a controlling length for the mtllib name from the first byte.
    // Give the fuzzer the whole 0..255 range; it may exceed the payload,
    // in which case we take what remains.
    size_t nameLen = static_cast<size_t>(data[0]);
    // A second control byte selects a trailing-structure mode so mutations
    // can drive the OBJ parser to end the buffer exactly at a directive char,
    // at a line-end, or embedded NUL -- the violated assumption.
    uint8_t mode = data[1];

    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    if (nameLen > payloadLen) {
        nameLen = payloadLen;
    }

    // Build the OBJ text container.
    // The 'mtllib <name>' line triggers ObjFileParser::getMaterialLib().
    // The name is attacker-controlled; getMaterialLib then tries to Open it in
    // the MemoryIOSystem (which only knows the magic file), fails, and attempts
    // the fallback '<model>.mtl' path -- also absent, so it skips. Either way we
    // exercise getMaterialLib's buffer-walk over the primary OBJ buffer tail.
    //
    // The remaining fuzz bytes become additional OBJ body lines so the top-level
    // parseFile() switch is driven over attacker-controlled directive chars with
    // the same unbounded ++m_DataIt / *m_DataIt pattern.
    std::string obj;
    obj.reserve(payloadLen + 64);

    // A minimal vertex so ObjMinSize and basic parsing are satisfied.
    obj += "v 0 0 0\n";

    // The material-library directive. Splice the carved name in raw (may contain
    // arbitrary bytes, line-ends, NULs -- all attacker-controlled).
    obj += "mtllib ";
    obj.append(reinterpret_cast<const char *>(payload), nameLen);

    // Depending on mode, control whether/what follows the mtllib directive so the
    // fuzzer can arrange for the OBJ buffer to end exactly at a directive char.
    switch (mode & 0x3) {
        case 0:
            // No newline after name: buffer may end mid-directive.
            break;
        case 1:
            obj += "\n";
            break;
        case 2:
            // Embedded NUL then newline.
            obj.push_back('\0');
            obj += "\n";
            break;
        default:
            obj += " \n";
            break;
    }

    // Append the rest of the payload as raw additional OBJ lines, so parseFile's
    // top-level switch walks attacker-controlled directive bytes (v/f/g/s/o/m/u...)
    // which also do bare ++m_DataIt / *m_DataIt on the primary buffer.
    if (nameLen < payloadLen) {
        obj.append(reinterpret_cast<const char *>(payload + nameLen),
                   payloadLen - nameLen);
    }

    // Import via the C API route-in (aiImportFileFromMemoryWithProperties).
    // Hint "obj" forces the OBJ importer regardless of content sniffing.
    const aiScene *sc1 = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    // Metamorphic idempotence oracle: importing the SAME buffer twice must yield
    // the same "did we get a scene" outcome and the same top-level mesh count.
    // A correct importer is deterministic on identical input; a disagreement is a
    // real defect (state leaking across imports) that no sanitizer flags.
    const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    bool got1 = (sc1 != nullptr);
    bool got2 = (sc2 != nullptr);

    if (got1 != got2) {
        fprintf(stderr,
                "[oracle:obj_import_determinism] identical OBJ buffer produced "
                "different success outcomes across repeated imports\n");
        std::abort();
    }

    if (got1 && got2) {
        if (sc1->mNumMeshes != sc2->mNumMeshes) {
            fprintf(stderr,
                    "[oracle:obj_mesh_count_determinism] identical OBJ buffer "
                    "produced differing mesh counts: %u vs %u\n",
                    sc1->mNumMeshes, sc2->mNumMeshes);
            std::abort();
        }
        if (sc1->mNumMaterials != sc2->mNumMaterials) {
            fprintf(stderr,
                    "[oracle:obj_material_count_determinism] identical OBJ buffer "
                    "produced differing material counts: %u vs %u\n",
                    sc1->mNumMaterials, sc2->mNumMaterials);
            std::abort();
        }
    }

    if (sc1) {
        aiReleaseImport(sc1);
    }
    if (sc2) {
        aiReleaseImport(sc2);
    }

    return 0;
}