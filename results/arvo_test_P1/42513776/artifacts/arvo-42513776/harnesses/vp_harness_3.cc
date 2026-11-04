#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Keep the project's OSS-Fuzz include block VERBATIM and FIRST.
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Public C API entry points into the same MD5 region, via a different route
// than Importer::ReadFileFromMemory used by the reference harness.
#include <assimp/importerdesc.h>

using namespace Assimp;

// This harness opens a NEW ROUTE into the MD5 parsing region:
// instead of Importer::ReadFileFromMemory (reference harness path), we drive
// the same bytes in through the C property-store API
// aiImportFileFromMemoryWithProperties, which constructs its own property
// store and dispatches through a different public surface. We force the
// ".md5mesh" hint so InternReadFile's extension dispatch calls LoadMD5MeshFile
// -> MD5Parser::MD5Parser -> ParseHeader -> SkipSpacesAndLineEnd, exercising
// the same root cause (unterminated header scan running off the heap buffer)
// along a path the reference target never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Attach a log stream so the logger path inside ParseHeader
    // (ASSIMP_LOG_INFO with the computed length) is actually exercised,
    // matching the non-null-logger branch in MD5Parser.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Create an empty property store to drive the ...WithProperties entry point.
    aiPropertyStore *props = aiCreatePropertyStore();

    // Carve a hint from the first byte to let the fuzzer steer between
    // MD5 sub-parsers (mesh / anim / camera), all of which route through the
    // same header-parsing root cause via different InternReadFile branches.
    // The PoC payload itself (the whole buffer) is passed unchanged as the
    // memory buffer, preserving the bytes-to-API mapping so the seed remains
    // valid.
    const char *hint;
    switch (data[0] & 0x3) {
        case 0:  hint = "md5mesh";   break;
        case 1:  hint = "md5anim";   break;
        case 2:  hint = "md5camera"; break;
        default: hint = "md5mesh";   break;
    }

    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        hint,
        props);

    if (sc) {
        aiReleaseImport(sc);
    }

    if (props) {
        aiReleasePropertyStore(props);
    }

    aiDetachLogStream(&stream);

    return 0;
}