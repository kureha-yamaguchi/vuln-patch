#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Keep the reference harness's bytes-to-API mapping EXACTLY so the
    // recorded PoC remains a valid seed: feed (data, size) directly to
    // ReadFileFromMemory with no re-encoding and no length prefix.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality | aiProcess_ValidateDataStructure,
        nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // NEW ROUTE: instead of ExportToBlob (which the existing harnesses use),
    // drive the file-path based Exporter::Export entry point. This exercises
    // the same FBX export call chain (ExportSceneFBX -> ExportBinary ->
    // WriteAllNodes -> WriteObjects) but through a distinct public API that
    // no accepted harness calls, writing through the default IOSystem.
    //
    // We first exercise the ASCII FBX exporter ("fbxa"), which reaches
    // ExportAscii / WriteAsciiSectionHeader -- a different entry into
    // WriteAllNodes/WriteObjects than the binary path. Then we exercise the
    // binary FBX exporter ("fbx"). Both are run before falling through, so on
    // a fixed build (where the known WriteObjects overflow is gone) the
    // fuzzer can explore both export paths from the same parsed scene.

    Exporter exporter;

    // ASCII FBX route (ExportAscii -> WriteAllNodes -> WriteObjects).
    aiReturn r_ascii = aiReturn_FAILURE;
    try {
        r_ascii = exporter.Export(sc, "fbxa", "/tmp/assimp_fuzz_out.fbx",
                                  aiProcess_ValidateDataStructure, nullptr);
    } catch (...) {
        r_ascii = aiReturn_FAILURE;
    }

    // Binary FBX route (ExportBinary -> WriteAllNodes -> WriteObjects).
    aiReturn r_binary = aiReturn_FAILURE;
    try {
        r_binary = exporter.Export(sc, "fbx", "/tmp/assimp_fuzz_out_bin.fbx",
                                   aiProcess_ValidateDataStructure, nullptr);
    } catch (...) {
        r_binary = aiReturn_FAILURE;
    }

    // Metamorphic / consistency oracle:
    // The ASCII and binary FBX exporters serialize the SAME aiScene through
    // the SAME WriteObjects()/WriteAllNodes() machinery. For a correct
    // implementation, whether a scene is exportable should not depend on the
    // binary-vs-ascii flag at the level of hard success/failure: if one
    // variant can fully serialize the geometry (success), the other should
    // not catastrophically fail with an internal error while the first
    // succeeds, since geometry-index handling (the root cause region) is
    // shared. We only flag the asymmetric case to avoid false positives from
    // format-specific limitations.
    if (r_ascii == aiReturn_SUCCESS && r_binary == aiReturn_OUTOFMEMORY) {
        fprintf(stderr,
                "[oracle:fbx_export_asymmetry] ascii succeeded but binary "
                "reported OOM on identical scene\n");
        std::abort();
    }
    if (r_binary == aiReturn_SUCCESS && r_ascii == aiReturn_OUTOFMEMORY) {
        fprintf(stderr,
                "[oracle:fbx_export_asymmetry] binary succeeded but ascii "
                "reported OOM on identical scene\n");
        std::abort();
    }

    return 0;
}