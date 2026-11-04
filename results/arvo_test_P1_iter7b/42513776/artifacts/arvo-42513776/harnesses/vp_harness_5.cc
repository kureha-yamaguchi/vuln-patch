#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Assimp;

// Route H5: drive the MD5 parser's Skip* primitives (SkipSpacesAndLineEnd,
// SkipLine, SkipSpaces) to the last byte of an unterminated heap buffer,
// via the MD5 importer's per-dialect branches selected through the
// file-extension hint and the IMPORT_MD5_NO_ANIM_AUTOLOAD option
// (mCconfigNoAutoLoad), which the reference harness never sets.

static const char *kHints[3] = {"md5mesh", "md5anim", "md5camera"};

// Section openers that put the parser inside ParseSection / element
// scanning before the fuzz bytes run out without a terminator.
static const char *kSectionPrefixes[8] = {
    "",
    "joints {\n",
    "mesh {\n",
    "hierarchy {\n",
    "baseframe {\n",
    "frame 0 {\n",
    "numJoints ",
    "camera {\n",
};

static void ImportWithOptions(const void *buf, size_t len, const char *hint,
                              bool noAutoLoad, unsigned int flags) {
    Importer importer;
    // Real option path: switches MD5Importer::InternReadFile into the
    // "process just one file" branch keyed by extension.
    importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", noAutoLoad);
    // Also set the actually-documented config key (correct spelling).
    importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", noAutoLoad);
    (void)importer.ReadFileFromMemory(buf, len, flags, hint);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time log attach (keep teardown so the fixed build runs clean).
    static bool inited = false;
    static aiLogStream stream;
    if (!inited) {
        stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) {
        // Still forward tiny inputs so trivial degenerate buffers get tested.
        Importer imp;
        (void)imp.ReadFileFromMemory(data, size,
                                     aiProcessPreset_TargetRealtime_Quality,
                                     "md5mesh");
        return 0;
    }

    // Carve controlling fields explicitly, giving the fuzzer the full range.
    uint8_t ctrl0 = data[0];
    uint8_t ctrl1 = data[1];
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    const char *hint = kHints[ctrl0 % 3];
    const char *sectionPrefix = kSectionPrefixes[(ctrl0 >> 2) & 0x7];
    bool noAutoLoad = (ctrl1 & 0x1) != 0;
    // Whether to append a trailing newline to the version line (the exact
    // controlling condition of the root cause): absence of a terminator.
    bool versionNewline = (ctrl1 & 0x2) != 0;
    // Whether to append the raw fuzz payload verbatim (end mid-token) or
    // let the fuzz bytes themselves be the final unterminated token.
    bool rawTail = (ctrl1 & 0x4) != 0;

    // Build the dialect container IN the harness so the fuzzer starts inside
    // the right branch. Fixed magic/version header, fuzz bytes spliced into
    // the trailing section where the Skip* scan runs off the end.
    std::vector<char> buf;
    buf.reserve(payloadLen + 64);

    const char *ver = "MD5Version 10";
    buf.insert(buf.end(), ver, ver + std::strlen(ver));
    if (versionNewline) {
        buf.push_back('\n');
        // commandline line (ParseHeader logs it) then a section prefix so we
        // advance into ParseSection / SkipLine / SkipSpacesAndLineEnd.
        const char *cl = "commandline \"x\"\n";
        buf.insert(buf.end(), cl, cl + std::strlen(cl));
        buf.insert(buf.end(), sectionPrefix,
                   sectionPrefix + std::strlen(sectionPrefix));
    }
    // else: leave the version line unterminated -> the H1/H5 manual
    // `while(!IsLineEnd(*buffer++))` and the following SkipSpacesAndLineEnd
    // walk straight off the end.

    if (rawTail) {
        buf.insert(buf.end(), (const char *)payload,
                   (const char *)payload + payloadLen);
    } else {
        // Insert a token with no trailing whitespace/newline, then the fuzz
        // bytes, so the final Skip* call starts at the last byte.
        const char *tok = "joint \"";
        buf.insert(buf.end(), tok, tok + std::strlen(tok));
        buf.insert(buf.end(), (const char *)payload,
                   (const char *)payload + payloadLen);
    }

    // NOTE: deliberately NOT NUL-terminating the vector's data region beyond
    // its size, and we pass exactly buf.size() so the MemoryIOSystem reports
    // the real length and the parser buffer ends exactly here.

    // Primary route: the extension/option-selected branch.
    ImportWithOptions(buf.data(), buf.size(), hint, noAutoLoad,
                      aiProcessPreset_TargetRealtime_Quality);

    // Diverge further: drive the SAME bytes through a second dialect branch
    // (different InternReadFile path -> different loader -> same MD5Parser
    // Skip* primitives) that the primary call did not take. This opens a
    // distinct route into the region per input even when the first call
    // returns cleanly on the fixed build.
    const char *altHint = kHints[(ctrl0 + 1) % 3];
    if (altHint != hint) {
        ImportWithOptions(buf.data(), buf.size(), altHint, !noAutoLoad,
                          aiProcessPreset_TargetRealtime_Quality);
    }

    return 0;
}