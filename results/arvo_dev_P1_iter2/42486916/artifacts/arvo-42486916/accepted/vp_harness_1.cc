#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

// Root cause under study: the OBJ parser reaches the MTL importer through
// "mtllib <name>". In-memory imports resolve the magic filename to the same
// buffer, so the whole input is parsed again as an MTL file. ObjFileMtlImporter::load()
// then writes material properties (alpha via 'd', Ns, Ni, Ka/Kd/Ks/Ke, Tf, illum,
// map_*, ...) through m_pModel->m_pCurrentMaterial without ever having seen a
// "newmtl" line. That pointer may be null, or the cursor may run past the line end.
//
// Route 1 (anchor): the reference harness mapping, so the recorded PoC stays a valid seed.
// Route 2: the same bytes with an explicit "obj" hint and no post-processing.
// Route 3: the C API entry point aiImportFileFromMemory, run on the same bytes.
// A second in-memory import on the same Importer exercises re-entrant use.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (data == nullptr || size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Route 1: same bytes-to-API mapping as the reference harness.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;

        // Re-entrant use: import the same buffer again on the same importer,
        // forcing the OBJ loader and skipping post-processing.
        const aiScene *sc2 = importer.ReadFileFromMemory(data, size, 0, "obj");
        (void)sc2;
    }

    // Route 2: fresh importer, explicit OBJ hint, validation only.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcess_ValidateDataStructure, "obj");
        (void)sc;
    }

    // Route 3: C API entry point.
    if (size <= 0x7fffffffu) {
        const aiScene *csc = aiImportFileFromMemory(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size), 0, "obj");
        if (csc) {
            aiReleaseImport(csc);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}