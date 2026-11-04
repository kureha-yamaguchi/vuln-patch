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

// Property key for MD5 no-auto-load (string literal, avoids header guesswork).
static const char *kMD5NoAutoLoad = "IMPORT_MD5_NO_ANIM_AUTOLOAD";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Use the first byte to pick an alternate route (hint / config), then feed
    // the remaining bytes verbatim as the file payload — preserving the PoC's
    // bytes-to-API mapping (no re-encoding, no length prefix) for the payload.
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    if (payloadLen == 0) {
        // Keep a valid non-empty payload so the anchor is still reachable with
        // the full input when selector consumes nothing meaningful.
        payload = data;
        payloadLen = size;
    }

    // Choose a hint that steers InternReadFile into a different extension branch
    // than the default null-hint mesh path exercised by accepted harnesses.
    const char *hint;
    switch (selector & 0x03) {
        case 0: hint = "md5anim"; break;   // -> LoadMD5AnimFile branch
        case 1: hint = "md5mesh"; break;   // explicit mesh-only branch
        case 2: hint = "md5camera"; break; // -> LoadMD5CameraFile branch
        default: hint = nullptr; break;    // default dual mesh+anim path
    }

    Importer importer;

    // Flip the no-auto-load config based on another selector bit. This drives
    // the mCconfigNoAutoLoad path in MD5Importer::InternReadFile, a route not
    // taken by the accepted harnesses, before reaching the anchored parse.
    if (selector & 0x04) {
        importer.SetPropertyInteger(kMD5NoAutoLoad, 1);
    } else {
        importer.SetPropertyInteger(kMD5NoAutoLoad, 0);
    }

    // Anchored call: same ReadFileFromMemory entry the reference harness uses,
    // same raw (buffer,len) mapping, but through a different hint/config route.
    const aiScene *sc = importer.ReadFileFromMemory(
        payload, payloadLen,
        aiProcessPreset_TargetRealtime_Quality,
        hint);

    (void)sc;

    return 0;
}