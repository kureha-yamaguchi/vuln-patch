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

// Target H5: reach SkipSpacesAndLineEnd via the ParseSection / SkipLine chain
// (NOT the ParseHeader path that the recorded PoC and sibling harnesses use).
//
// Route: ReadFileFromMemory -> MD5Importer::InternReadFile -> LoadMD5MeshFile
//        -> MD5Parser ctor -> ParseHeader (survives) -> ParseSection loop
//        -> SkipLine / SkipSpacesAndLineEnd with the buffer sitting at the
//        very last byte of the heap allocation.
//
// We build the container in the harness: a VALID "MD5Version 10\n" header so
// ParseHeader completes cleanly, followed by section bytes carved from the
// fuzz input that end mid-token with no trailing newline.  That forces the
// unbounded Skip* scanners inside ParseSection to walk off the end.
//
// IMPORTANT: LoadFileIntoMemory runs CommentRemover::RemoveLineComments("//")
// over the buffer first.  That pass has its own unrelated strncmp overflow.
// To keep our crashes attributable to the MD5Parser Skip* assumption (and to
// avoid re-finding the comment-remover bug), we strip all '/' characters from
// the section payload so the "//" comment matcher never engages.

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        // Keep the null logger so DefaultLogger::isNullLogger() short-circuits
        // the logging work in the parser; initialise once.
        g_init = true;
    }

    // Minimum to be meaningful.
    if (size < 1) {
        return 0;
    }

    // Carve a single control byte: how many header spaces / where the section
    // begins.  Give the fuzzer the whole range; do not clamp to "safe".
    const uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // Build the in-memory MD5 mesh file.
    std::string buf;
    buf.reserve(payload_len + 64);

    // Valid header line that passes ParseHeader: TokenMatch("MD5Version"),
    // strtoul10 -> 10, SkipLine, the manual loop, and the final
    // SkipSpacesAndLineEnd all succeed because of this newline.
    buf += "MD5Version 10";
    // ctrl low bit decides whether the version line has trailing spaces,
    // nudging SkipSpaces/SkipLine state without breaking the header.
    if (ctrl & 0x01) {
        buf += "   ";
    }
    buf += "\n";

    // A second well-formed line so the header's trailing SkipSpacesAndLineEnd
    // lands safely and the section loop begins with buffer inside bounds.
    buf += "commandline \"x\"\n";

    // Now splice the fuzz payload as raw section content.  We strip '/' so the
    // comment-removal stage never matches "//" and we stay on the MD5Parser
    // scanning path.  We deliberately do NOT append a trailing newline: the
    // file ends mid-token, which is exactly the condition that makes the
    // unbounded Skip* scanners in ParseSection/SkipLine overrun.
    //
    // We also give the section an opening token so ParseSection enters its
    // token/brace scanning logic rather than bailing immediately.
    if (ctrl & 0x02) {
        buf += "numJoints ";
    } else {
        buf += "joints {";
    }

    for (size_t i = 0; i < payload_len; ++i) {
        char c = (char)payload[i];
        if (c == '/') {
            c = ' ';          // defuse the comment-remover path
        }
        if (c == '\0') {
            c = ' ';          // keep bytes as live content, not early NUL
        }
        buf += c;
    }

    // Intentionally NO final newline / NO closing brace: the buffer ends
    // mid-section so Skip* walks to (and past) the final byte.

    // Drive through the public in-memory API, routing to the MD5 mesh loader
    // via the extension hint.  This is a different entry construction than the
    // PoC (which used a bare header and the ParseHeader path); here the work
    // reaches SkipSpacesAndLineEnd from the ParseSection loop.
    {
        Importer importer;
        importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "md5mesh");
        // scene (if any) is owned by importer; do not free.
    }

    return 0;
}