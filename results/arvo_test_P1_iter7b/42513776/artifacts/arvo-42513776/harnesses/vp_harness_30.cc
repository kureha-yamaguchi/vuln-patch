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

// H4: MD5Parser constructor / section-loop route.
//
// Root cause: the MD5 parser trusts that the in-memory buffer is
// NUL-terminated and that line/space scanning stops within fileSize.
// SkipSpacesAndLineEnd and the manual `while (!IsLineEnd(*buffer++))`
// loop in ParseHeader walk past the end of the heap buffer when the
// file ends mid-token without a terminating newline.  The constructor
// never establishes a bufferEnd sentinel, so the same unbounded scan
// primitives are used by the ParseSection loop reached from the
// constructor as well.
//
// This harness emits a FIXED, VALID 'MD5Version 10\n' header prefix so
// that ParseHeader passes, then splices fuzzer-owned bytes as a
// truncated section body.  The library starts inside the md5mesh
// dialect and the fuzzer explores the section-loop scanning paths
// (ParseSection) reached from the constructor rather than re-finding
// the header-site overrun.
//
// New route versus the accepted set: we use the explicit pHint
// ("md5mesh") on ReadFileFromMemory so InternReadFile deterministically
// routes to LoadMD5MeshFile ONLY (bypassing the default
// mesh-then-anim fallthrough), and we build the container in-harness so
// the valid header prefix guarantees the constructor's section loop is
// entered with a truncated body.

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise logging once (predefined stream, like the reference target).
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // Carve one control byte that selects which (valid) section keyword
    // we append after the valid header, so the fuzzer can steer which
    // section-parse path the constructor takes.  The remainder of the
    // input is spliced raw as the (deliberately possibly-truncated)
    // section body.
    const char *sectionKw;
    size_t off = 0;
    uint8_t sel = 0;
    if (size > 0) {
        sel = data[0];
        off = 1;
    }
    switch (sel % 5) {
        case 0: sectionKw = "commandline "; break;
        case 1: sectionKw = "numJoints ";   break;
        case 2: sectionKw = "numMeshes ";   break;
        case 3: sectionKw = "joints {";     break;
        default: sectionKw = "mesh {";      break;
    }

    // Build the in-memory container: a valid MD5 header prefix followed
    // by a chosen section keyword and then the raw fuzz payload.  We do
    // NOT append a trailing newline/NUL: the whole point is that the
    // buffer may end mid-token so the section loop's unbounded scan runs
    // off the end.
    std::string blob;
    blob.reserve(32 + size);
    blob.append("MD5Version 10\n");
    blob.append(sectionKw);
    if (off < size) {
        blob.append(reinterpret_cast<const char *>(data + off), size - off);
    }

    if (blob.empty()) {
        return 0;
    }

    // Drive through ReadFileFromMemory with an explicit md5mesh hint so
    // InternReadFile routes straight to LoadMD5MeshFile, which builds the
    // MD5Parser over this raw buffer -> ParseHeader (passes) ->
    // ParseSection loop over the truncated body.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        blob.data(), blob.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "md5mesh");
    (void)sc;

    return 0;
}