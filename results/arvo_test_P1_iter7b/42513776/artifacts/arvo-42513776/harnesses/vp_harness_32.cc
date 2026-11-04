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

// H5: drive bytes into MD5Parser::SkipSpacesAndLineEnd through a different
// route than the recorded PoC. We route via the md5camera dialect (a distinct
// InternReadFile branch) and also toggle the NO_ANIM_AUTOLOAD config path so
// mesh-only parsing is reached, giving the fuzzer several ways to position the
// parse buffer at end-of-data inside the same unbounded Skip* scanner.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve controlling fields explicitly from the fuzz bytes.
    const uint8_t route = data[0];
    const bool noAutoload = (data[1] & 1) != 0;

    // Remaining bytes are the payload spliced after a fixed MD5 header prefix.
    const uint8_t *payload = data + 2;
    const size_t payloadLen = size - 2;

    // Build an MD5 container in the harness: fixed "MD5Version 10" so the
    // library takes the MD5 branch, then splice the fuzz bytes directly after
    // it WITHOUT any trailing newline/NUL so the scanner walks to end-of-data.
    static const char kHeader[] = "MD5Version 10";
    const size_t headerLen = sizeof(kHeader) - 1;

    size_t bufLen = headerLen + payloadLen;
    char *buf = (char *)std::malloc(bufLen ? bufLen : 1);
    if (!buf) {
        return 0;
    }
    std::memcpy(buf, kHeader, headerLen);
    if (payloadLen) {
        std::memcpy(buf + headerLen, payload, payloadLen);
    }

    // Select the dialect hint: route into a branch of InternReadFile that is
    // not the default md5mesh path exercised by the recorded PoC.
    const char *hint;
    switch (route % 3u) {
        case 0: hint = "md5camera"; break;
        case 1: hint = "md5anim";   break;
        default: hint = "md5mesh";  break;
    }

    Importer importer;
    // Toggle the auto-load config; with this true the importer processes just
    // one MD5 part type instead of chaining mesh+anim, a distinct call path.
    importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", noAutoload);

    const aiScene *sc = importer.ReadFileFromMemory(
        buf, bufLen, aiProcessPreset_TargetRealtime_Quality, hint);
    (void)sc;

    std::free(buf);
    return 0;
}