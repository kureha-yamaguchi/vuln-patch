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

// Sibling-bug harness: drive the fuzz bytes directly into the MD5 mesh parser
// path (MD5Importer::LoadMD5MeshFile -> MD5Parser::MD5Parser ->
// MD5Parser::ParseHeader -> SkipSpacesAndLineEnd). The generic reference
// harness lets assimp auto-detect the format, which rarely selects MD5; here we
// pin the format hint to "md5mesh" so the same PoC bytes land in ParseHeader,
// which is exactly where the fix sits. This opens the most direct route into
// the patched region and lets mutations exercise the end-of-buffer handling
// that SkipLine()/SkipSpacesAndLineEnd rely on.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Attach a null logger-ish stream like the reference harness so logging
    // paths inside ParseHeader (ASSIMP_LOG_INFO) are exercised.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    {
        Importer importer;
        // Pin the hint to md5mesh so InternReadFile dispatches to
        // LoadMD5MeshFile, which constructs the MD5Parser on the raw bytes.
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            "md5mesh");
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}