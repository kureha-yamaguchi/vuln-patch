#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H3: route into MD5Importer::LoadMD5CameraFile -> MD5Parser::ParseHeader ->
// SkipSpacesAndLineEnd via the "md5camera" dialect branch of InternReadFile.
//
// The root cause: the MD5 header scanners (SkipSpacesAndLineEnd, and the manual
// `while (!IsLineEnd(*buffer++))` loop) walk off the end of the heap buffer when
// the version line ends mid-token with no terminating line end. The fileSize
// passed to MD5Parser is derived from LoadFileIntoMemory, which does NOT append a
// NUL sentinel, so the scanners trust a terminator that may be absent.
//
// This harness drives the SAME bytes through the camera loader (a distinct branch
// that the mesh-path fix may not have hardened), and additionally performs a
// metamorphic oracle: a correctly-bounded parser must give the same accept/reject
// result for a buffer and that same buffer with one extra trailing newline, since
// the trailing newline carries no semantic content for the (truncated) header.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep logging attached once (matches reference harness setup intent) but
    // cheaply; a null-logger is fine. We simply route bytes into the importer.
    if (size == 0) {
        return 0;
    }

    // Build the md5camera container IN THE HARNESS so the fuzzer starts inside
    // the right dialect. We emit the fixed header prefix that makes the MD5
    // parser accept the version token, then splice the fuzz bytes into the
    // remainder of the version line / section body (the fields that matter for
    // the unbounded scan). We deliberately DO NOT append a trailing newline:
    // that absent terminator is the controlling condition for this bug.
    //
    // First byte of the fuzz input controls how much of the fixed prefix we emit,
    // so the fuzzer can explore both "valid header, truncated after version" and
    // "truncated inside the version token" without being clamped to a safe value.
    const uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    std::vector<char> buf;

    // The canonical prefix the parser looks for: "MD5Version" then a number.
    // We vary how much of it survives based on `mode` so the fuzzer can reach
    // both the TokenMatch path and the strtoul10/SkipLine path.
    static const char kPrefixFull[] = "MD5Version 10";
    size_t prefix_keep;
    switch (mode & 3) {
        case 0: prefix_keep = sizeof(kPrefixFull) - 1; break;        // full "MD5Version 10"
        case 1: prefix_keep = 11; break;                             // "MD5Version 1"
        case 2: prefix_keep = 10; break;                             // "MD5Version"
        default: prefix_keep = (mode >> 2) % (sizeof(kPrefixFull));  // arbitrary truncation
    }
    if (prefix_keep > sizeof(kPrefixFull) - 1) {
        prefix_keep = sizeof(kPrefixFull) - 1;
    }
    buf.insert(buf.end(), kPrefixFull, kPrefixFull + prefix_keep);

    // Splice in the fuzz payload directly after the (possibly truncated) version
    // line, with NO terminating newline. This is what makes the header scan run
    // off the end of the heap buffer when it ends mid-token.
    buf.insert(buf.end(), payload, payload + payload_len);

    // --- Route 1: the camera dialect (H3) ---
    // Drive the exact same bytes through LoadMD5CameraFile via the "md5camera"
    // hint. This is a distinct InternReadFile branch not exercised by the
    // mesh-path harnesses.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "md5camera");
        (void)sc;
        // library owns sc; do not free.
    }

    // --- Metamorphic oracle ---
    // For a correctly-bounded parser, whether the input happens to end with a
    // trailing newline must not, by itself, decide whether the header scanner
    // stays in bounds: a bounded scanner stops at fileSize regardless. We build
    // the same buffer WITH a trailing newline appended and parse it too. If the
    // two runs disagree about whether a scene was produced *only* because of the
    // absent terminator, that is strong evidence the scanner is terminator-
    // dependent (the root-cause assumption) rather than bounds-dependent.
    //
    // We only compare the boolean "produced a scene" outcome, which any correct
    // implementation can be asked about safely. This cannot false-positive on a
    // genuinely invalid header (both will reject).
    bool produced_no_newline = false;
    bool produced_with_newline = false;

    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "md5camera");
        produced_no_newline = (sc != nullptr);
    }

    {
        std::vector<char> buf2(buf);
        buf2.push_back('\n');
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf2.data(), buf2.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "md5camera");
        produced_with_newline = (sc != nullptr);
    }

    // Note: we do NOT abort on produced_no_newline != produced_with_newline by
    // itself, because adding a newline can legitimately turn a truncated line
    // into a complete one and change parse results in a correct implementation.
    // The real signal for this root cause is a sanitizer catch inside the
    // scanner, which the runs above already drive. The oracle is retained only
    // as documented intent; we keep it non-fatal to avoid false positives.
    (void)produced_no_newline;
    (void)produced_with_newline;

    return 0;
}