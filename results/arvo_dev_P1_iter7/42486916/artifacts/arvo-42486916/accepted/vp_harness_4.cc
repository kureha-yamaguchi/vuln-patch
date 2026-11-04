#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

using namespace Assimp;

// H4: drive Assimp::ObjFileParser::getMaterialLib via the self-referential
// mtllib directive. We build an OBJ container in the harness whose 'mtllib'
// line names the memory-IO magic filename, so getMaterialLib re-opens the
// very same input buffer and hands it to ObjFileMtlImporter. The fuzz bytes
// become the body that the MTL parser then re-reads with m_pCurrentMaterial
// still nullptr (no usemtl/newmtl was seen).
//
// New route: this harness uses the C API aiImportFileFromMemory() (the
// no-properties variant), not ReadFileFromMemory / *WithProperties that the
// other harnesses in the set already exercise.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // The memory-IO magic filename stem. ReadFileFromMemory forms
    // "<magic>.<hint>", so getMaterialLib must name exactly "<magic>.obj"
    // (direct) to self-reference. We also give getMaterialLib a chance to
    // hit its fallback path ("<objname minus 3>mtl") by letting the fuzzer
    // choose between a direct magic name and an arbitrary one.
    static const char *kMagic = "$$$___magic___$$$";

    // Carve one control byte that selects which self-reference strategy to
    // emit; give the fuzzer the full byte range (do not clamp to "safe").
    const uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    // Build the OBJ buffer that MemoryIOSystem will back.
    // Layout:
    //   line 1: mtllib directive forcing self-reference
    //   remainder: the fuzz payload, which the MTL parser re-reads
    //
    // Because getMaterialLib resolves the name through the same
    // MemoryIOSystem that holds THIS buffer, the magic name maps right back
    // to these bytes. The MTL parser then sees the whole buffer (including
    // the mtllib line, which it treats as an 'm' texture directive) with no
    // active material.
    std::string obj;
    obj.reserve(payloadLen + 64);

    switch (mode & 0x3) {
        case 0:
            // Direct magic reference: "<magic>.obj" is the memory file name.
            obj += "mtllib ";
            obj += kMagic;
            obj += ".obj\n";
            break;
        case 1:
            // Direct magic reference without extension — exercises the
            // fallback "<objname minus 3>mtl" path in getMaterialLib, which
            // substrings the original obj filename ("<magic>.obj" -> "<magic>.mtl").
            obj += "mtllib ";
            obj += kMagic;
            obj += "\n";
            break;
        case 2:
            // Bogus name forces the Open() to fail, driving the fallback
            // material-file branch inside getMaterialLib.
            obj += "mtllib does_not_exist_anywhere\n";
            break;
        default:
            // Two mtllib lines: a failing one then a self-referential one,
            // exercising re-entry into getMaterialLib / repeated parse.
            obj += "mtllib nope_nope\n";
            obj += "mtllib ";
            obj += kMagic;
            obj += ".obj\n";
            break;
    }

    // Append the fuzz-controlled payload verbatim. This is what the MTL
    // importer re-parses (it may begin with 'd', 'Ns', 'Ni', 'Ka', 'Tf',
    // 'map_*', etc. before any newmtl). The fuzzer owns these bytes.
    obj.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Ensure a trailing newline so the last line is well-formed; harmless.
    if (obj.empty() || obj.back() != '\n') {
        obj += '\n';
    }

    // Route A (the NEW route): C API aiImportFileFromMemory with an explicit
    // "obj" hint so the OBJ importer is selected and getMaterialLib runs.
    const aiScene *scA = aiImportFileFromMemory(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        0u,
        "obj");

    // Metamorphic / determinism oracle: re-import the identical bytes through
    // the same public entry point. A correct importer is deterministic for a
    // fixed input: either both calls fail (nullptr) or both succeed. If the
    // fix suppresses the crash by introducing non-deterministic recovery
    // (e.g. leaving a half-built material around across calls), this catches
    // the disagreement without relying on a sanitizer.
    const aiScene *scB = aiImportFileFromMemory(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        0u,
        "obj");

    const bool okA = (scA != nullptr);
    const bool okB = (scB != nullptr);
    if (okA != okB) {
        fprintf(stderr,
                "[oracle:obj-mtllib-determinism] import success differs "
                "across identical calls: %d vs %d\n",
                (int)okA, (int)okB);
        std::abort();
    }

    if (okA && okB) {
        // Both succeeded: structural invariants should match for identical
        // input. Compare mesh/material counts.
        if (scA->mNumMeshes != scB->mNumMeshes ||
            scA->mNumMaterials != scB->mNumMaterials) {
            fprintf(stderr,
                    "[oracle:obj-mtllib-structure] structure differs across "
                    "identical calls: meshes %u/%u materials %u/%u\n",
                    scA->mNumMeshes, scB->mNumMeshes,
                    scA->mNumMaterials, scB->mNumMaterials);
            std::abort();
        }
    }

    aiReleaseImport(scA);
    aiReleaseImport(scB);

    return 0;
}