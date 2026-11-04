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

// Sibling-route harness for the MD5 header parser overflow.
//
// The anchored crash was found through Importer::ReadFileFromMemory with a
// NULL hint (generic format sniffing). Here we deliberately open a different
// route into the exact same touched region (MD5Parser::ParseHeader ->
// SkipSpacesAndLineEnd) by forcing the "md5mesh" extension hint, which makes
// InternReadFile dispatch straight into LoadMD5MeshFile without relying on
// content sniffing. We also exercise the uncovered C entry point
// aiImportFileFromMemoryWithProperties (+ property store) as a second,
// independent path through the same parser, and cross-check the two paths.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // The MD5 parser needs at least the "MD5Version" token region to engage.
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Route A: C++ Importer with explicit "md5mesh" hint.
    // This forces InternReadFile -> LoadMD5MeshFile -> MD5Parser::ParseHeader,
    // a dispatch path the generic (NULL-hint) harness does not take.
    bool successA = false;
    {
        Importer importer;
        const aiScene *scA = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            "md5mesh");
        successA = (scA != nullptr);
    }

    // Route B: C API aiImportFileFromMemoryWithProperties with a property store
    // and the same "md5mesh" hint. This is an entirely different public entry
    // point into the same MD5 parser region.
    bool successB = false;
    {
        aiPropertyStore *props = aiCreatePropertyStore();
        const aiScene *scB = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcessPreset_TargetRealtime_Quality,
            "md5mesh",
            props);
        successB = (scB != nullptr);
        if (scB != nullptr) {
            aiReleaseImport(scB);
        }
        aiReleasePropertyStore(props);
    }

    // Metamorphic oracle: the C++ Importer and the C property-store API are two
    // thin wrappers over the identical MemoryIOSystem + MD5 importer pipeline,
    // invoked with byte-identical input and the same hint. Any correct
    // implementation must reach the same accept/reject verdict. A divergence
    // here means one path mishandled the parsed header state that the other
    // path handled (exactly the kind of inconsistency a narrow symptom-only
    // fix can leave behind).
    if (successA != successB) {
        fprintf(stderr,
                "[oracle:md5-route-divergence] cpp=%d c=%d for identical md5mesh input\n",
                (int)successA, (int)successB);
        std::abort();
    }

    aiDetachLogStream(&stream);
    return 0;
}