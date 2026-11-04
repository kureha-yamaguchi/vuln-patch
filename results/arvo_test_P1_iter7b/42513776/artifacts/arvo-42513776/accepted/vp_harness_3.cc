#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace Assimp;

// H3: route into MD5Importer::LoadMD5CameraFile via the md5camera dialect.
//
//   ReadFileFromMemory(data,size,flags,"md5camera")
//     -> InternReadFile  (extension == "md5camera")
//       -> LoadMD5CameraFile
//         -> MD5Parser::MD5Parser
//           -> MD5Parser::ParseHeader
//             -> SkipSpacesAndLineEnd   (unbounded scan past buffer end)
//
// The reference harness passes nullptr as the hint, which routes to the mesh
// loader via the auto-detect path. Here we force the camera dialect so the
// fuzzer starts inside LoadMD5CameraFile -- a branch no accepted harness
// reaches. We prime the buffer with the fixed MD5 header prefix that makes
// ParseHeader take its parse path, then splice the fuzz bytes in after it so
// the controlling field (presence/absence of a trailing newline, remaining
// token bytes, file length) is driven directly by libFuzzer's mutations.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise logging once; harmless to re-attach but keep it cheap.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Build the md5camera container in the harness. Start with the fixed
    // header token that routes ParseHeader into its scanning code, then append
    // the raw fuzz bytes verbatim (no re-encoding) so the PoC maps straight
    // through and mutations can remove/alter the trailing line end.
    static const char kPrefix[] = "MD5Version 10";
    const size_t prefixLen = sizeof(kPrefix) - 1;

    std::vector<uint8_t> buf;
    buf.reserve(prefixLen + size);
    buf.insert(buf.end(), kPrefix, kPrefix + prefixLen);
    buf.insert(buf.end(), data, data + size);

    if (buf.empty()) {
        return 0;
    }

    Importer importer;

    // Drive the buffer through the camera dialect branch. This exercises
    // MD5Importer::LoadMD5CameraFile -- not called by any accepted harness --
    // and reaches the same unbounded SkipSpacesAndLineEnd scan in ParseHeader.
    importer.ReadFileFromMemory(buf.data(), buf.size(),
                                aiProcessPreset_TargetRealtime_Quality,
                                "md5camera");

    // Also drive the identical bytes through the raw fuzz input under the
    // camera dialect, so the fuzzer can explore the branch directly on the
    // original (un-prefixed) bytes once the prefixed variant is hardened.
    if (size > 0) {
        Importer importer2;
        importer2.ReadFileFromMemory(data, size,
                                     aiProcessPreset_TargetRealtime_Quality,
                                     "md5camera");
    }

    return 0;
}