#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Hints that route the in-memory buffer into the OBJ importer (and thus,
// via an "mtllib" directive, into ObjFileMtlImporter::load -> getFloatValue).
// The MTL parser is also reachable when the whole buffer is treated as the
// material file through the fallback-open path in getMaterialLib().
static const char *kHints[] = { nullptr, "obj", "mtl" };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ANCHOR: exact same bytes-to-API mapping as the reference harness.
    // The recorded PoC (an OBJ referencing an mtllib) must stay a valid seed:
    // pass (data, size) straight through with the default (nullptr) hint so
    // the OBJ importer is selected by content detection, drives
    // ObjFileParser::parseFile -> getMaterialLib -> ObjFileMtlImporter, and
    // reaches getFloatValue along the unhardened iterator-advance path.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    // EXPLORE: drive the SAME buffer through sibling entry points / hints.
    // Using an explicit "obj"/"mtl" hint forces the OBJ/MTL code path even
    // when content detection would route elsewhere, exercising the same
    // getFloatValue / load() iterator assumptions from different call shapes.
    // Re-entrant reuse of one Importer also tests state carried between runs.
    {
        Importer importer;
        for (size_t i = 0; i < sizeof(kHints) / sizeof(kHints[0]); ++i) {
            const aiScene *sc = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, kHints[i]);
            (void)sc;
            // Second pass with no post-processing to vary the path a little.
            importer.ReadFileFromMemory(data, size, 0, kHints[i]);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}