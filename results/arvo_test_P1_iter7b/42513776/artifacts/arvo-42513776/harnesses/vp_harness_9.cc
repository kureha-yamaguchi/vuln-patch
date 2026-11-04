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

// Build an MD5 container whose header line is followed by fuzzer-controlled
// bytes, deliberately keeping the buffer FREE of '/' so the shared
// CommentRemover::RemoveLineComments preprocessing pass (an unrelated,
// separately-reported overflow) never engages. This keeps any crash inside
// the MD5Parser Skip* scanning region we actually care about.
static void sanitize_no_comments(char *p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        // '/' is the only character that drives RemoveLineComments' strncmp.
        if (p[i] == '/') p[i] = ' ';
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a byte to decide dialect + some payload.
    if (size < 2) {
        return 0;
    }

    // First byte selects which MD5 dialect (loader entry point) to drive.
    // This is the controlling field the fuzzer gets to vary across the whole
    // range; we do NOT clamp it to a single "safe" value.
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    const size_t payload_len = size - 1;

    // The fixed MD5 header that routes into MD5Parser::ParseHeader.
    // We emit the magic/version bytes ourselves so the fuzzer starts inside
    // the right dialect instead of having to rediscover them.
    static const char kHeader[] = "MD5Version 10";
    const size_t header_len = sizeof(kHeader) - 1;

    // Pick the loader branch via the pHint extension string.
    //   - "md5camera" -> LoadMD5CameraFile  (NEW route: not exercised before)
    //   - "md5anim"   -> LoadMD5AnimFile    (NEW route)
    //   - default ""  -> LoadMD5MeshFile (+anim) (anchor route)
    const char *hint;
    switch (selector % 3) {
        case 0: hint = "md5camera"; break;
        case 1: hint = "md5anim";   break;
        default: hint = "md5mesh";  break;
    }

    // Assemble the in-memory file: header + a space + the fuzz payload.
    // We intentionally DO NOT append a trailing newline here; this is the
    // controlling condition (file ends mid-token) that the Skip* scanners
    // assume never happens.
    const size_t total = header_len + 1 + payload_len;
    char *buf = (char *)malloc(total);
    if (!buf) {
        return 0;
    }
    memcpy(buf, kHeader, header_len);
    buf[header_len] = ' ';
    memcpy(buf + header_len + 1, payload, payload_len);

    // Steer away from the unrelated RemoveLineComments overflow.
    sanitize_no_comments(buf, total);

    {
        Importer importer;
        // Drive the chosen loader entry point via pHint. This routes into
        // MD5Importer::InternReadFile -> Load*File -> MD5Parser::MD5Parser ->
        // ParseHeader / ParseSection -> SkipSpacesAndLineEnd, with the buffer
        // ending mid-token (no trailing line end).
        importer.ReadFileFromMemory(buf, total,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    hint);
    }

    free(buf);
    return 0;
}