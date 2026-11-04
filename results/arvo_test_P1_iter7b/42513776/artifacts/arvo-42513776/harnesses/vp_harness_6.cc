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

// Build an md5camera (and alternatively md5anim) container in-harness so the
// library routes directly into the dialect's loader -> MD5Parser -> ParseHeader
// -> SkipSpacesAndLineEnd without having to rediscover the dialect. The fuzzer
// mutates the trailing bytes which control whether the version line / token
// terminates before end-of-buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a couple of bytes to carve a routing selector + payload.
    if (size < 2) {
        return 0;
    }

    // Carve a selector byte to choose which MD5 dialect entry point we route
    // through. We explicitly give the fuzzer the whole range; both md5camera
    // and md5anim construct the identical MD5Parser over a raw unterminated
    // buffer and reach the same unbounded SkipSpacesAndLineEnd scanner, but via
    // distinct InternReadFile branches than the md5mesh PoC path.
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Fixed header bytes that make the MD5 header grammar accept the first
    // line, so parsing advances past the version token and into the
    // line-end / space scanning that overruns when the buffer ends mid-token.
    //
    // We deliberately do NOT append a trailing newline after splicing the
    // fuzz payload: the controlling field here is "does the scan find a
    // terminator before bufferEnd". Leaving it absent is the whole point.
    static const char kHdr[] = "MD5Version 10";
    const size_t hdrLen = sizeof(kHdr) - 1;

    // Assemble: header, a single space (so SkipSpaces/strtoul10 has something
    // after the version token), then the raw fuzz payload spliced directly in.
    // We scrub '/' bytes out of the payload so we never drive the shared
    // RemoveLineComments ("//") comment-stripping stage, which hosts an
    // unrelated strncmp overflow outside this set's root cause.
    size_t totalLen = hdrLen + 1 + payloadLen;
    char *buf = (char *)std::malloc(totalLen);
    if (!buf) {
        return 0;
    }

    std::memcpy(buf, kHdr, hdrLen);
    buf[hdrLen] = ' ';
    for (size_t i = 0; i < payloadLen; ++i) {
        char c = (char)payload[i];
        if (c == '/') {
            c = '.'; // keep length identical, avoid the comment-strip path
        }
        buf[hdrLen + 1 + i] = c;
    }

    // Route through the public memory-import API. Use the hint to force the
    // dialect branch inside MD5Importer::InternReadFile. The md5camera and
    // md5anim hints select loaders no accepted harness has driven through this
    // combination, opening a new route into the same unbounded scanner.
    const char *hint;
    switch (selector % 3) {
        case 0: hint = "md5camera"; break; // LoadMD5CameraFile branch
        case 1: hint = "md5anim";   break; // LoadMD5AnimFile branch
        default: hint = "md5camera"; break;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf, totalLen,
        aiProcessPreset_TargetRealtime_Quality,
        hint);
    (void)sc;

    // The library owns nothing of `buf` after this call returns (MemoryIOSystem
    // copies/keeps its own view only for the duration of ReadFileFromMemory and
    // the importer restores its IO handler before returning), so we free it.
    std::free(buf);

    return 0;
}