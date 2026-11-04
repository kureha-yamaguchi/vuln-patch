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

// H5: reach SkipSpacesAndLineEnd via the ParseSection / SkipLine chain
// (not the header path), through the md5anim loader entry point.
//
// Route: ReadFileFromMemory(pHint="md5anim") -> InternReadFile -> LoadMD5AnimFile
//        -> MD5Parser(ctor) -> ParseHeader (valid, passes) -> ParseSection loop
//        -> SkipLine / SkipSpacesAndLineEnd with buffer at end-of-data.
//
// We build a well-formed "MD5Version 10" header so ParseHeader succeeds, then
// splice fuzz bytes into the SECTION body which ends mid-token with no trailing
// newline, so the section-scanning primitives walk off the end of the heap
// buffer. The controlling field (section content / terminator presence) is taken
// straight from the fuzz bytes and left unclamped.
//
// We deliberately strip '/' from the fuzzed payload so the shared comment-
// stripping pass (CommentRemover::RemoveLineComments / strncmp) never sees a
// "//" token -- that is a different, unrelated sibling defect we must not drive.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise library logging once.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    if (size < 1) {
        return 0;
    }

    // Fixed, valid MD5 header that ParseHeader accepts: "MD5Version 10\n"
    // followed by a commandline line (the ParseHeader manual loop needs a
    // line end there), then section content built from fuzz bytes.
    static const char kHeader[] =
        "MD5Version 10\n"
        "commandline \"\"\n";

    const size_t headerLen = sizeof(kHeader) - 1;

    // Carve a one-byte mode selector so mutations explore both a clean
    // section-terminated body and a truncated (mid-token) one.
    const uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the in-memory file: header + a section keyword + fuzzed body.
    // The section keyword "numJoints " routes into ParseSection's scanning,
    // after which the fuzzed bytes decide whether the buffer ends mid-token.
    static const char kSectionKey[] = "numJoints ";
    const size_t keyLen = sizeof(kSectionKey) - 1;

    // Optionally append more section-ish structure so SkipLine / SkipSpaces
    // get exercised from the section loop rather than from the header.
    static const char kSectionBody[] =
        "\nhierarchy {\n";
    const size_t bodyLen = sizeof(kSectionBody) - 1;

    // Total buffer size.
    size_t total = headerLen + keyLen + bodyLen + payloadLen;
    char *buf = (char *)malloc(total + 1);
    if (!buf) {
        return 0;
    }

    size_t off = 0;
    memcpy(buf + off, kHeader, headerLen);
    off += headerLen;
    memcpy(buf + off, kSectionKey, keyLen);
    off += keyLen;

    if (mode & 1) {
        // Include some structured section body before the fuzz tail so the
        // section-parse loop advances, then the fuzz tail decides the ending.
        memcpy(buf + off, kSectionBody, bodyLen);
        off += bodyLen;
    }

    // Copy the fuzzed payload, filtering out '/' so we never synthesise a
    // "//" line comment that would divert into the unrelated comment-remover
    // overflow. Also filter NUL so the body length is honest.
    for (size_t i = 0; i < payloadLen; ++i) {
        unsigned char c = payload[i];
        if (c == '/' || c == '\0') {
            c = ' ';
        }
        buf[off++] = (char)c;
    }

    // IMPORTANT: do NOT append a trailing newline/terminator here. The whole
    // point of H5 is that the section body may end mid-token; LoadFileIntoMemory
    // allocates exactly fileSize bytes, so the Skip* primitives have no bound.
    // (ASan owns the heap-buffer boundary; the library's own copy is what
    // overruns.) We still NUL-terminate our *own* malloc so free() etc. are
    // clean, but the library makes its own sized copy of (buf, off).
    buf[off] = '\0';

    // Drive through the md5anim entry point (new route vs. the md5mesh anchor),
    // which constructs the same MD5Parser and reaches the same section scanner.
    {
        Importer importer;
        importer.ReadFileFromMemory(buf, off,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    "md5anim");
    }

    free(buf);
    return 0;
}