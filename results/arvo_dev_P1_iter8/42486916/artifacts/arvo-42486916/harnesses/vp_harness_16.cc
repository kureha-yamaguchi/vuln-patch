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

// H9: AcGetString — AC3D (.ac) dialect parallel sibling.
//
// Root cause under test: a scanner advances past a one-char match (here, the
// opening '"') and then dereferences / copies forward from the iterator while
// assuming the buffer still has bytes. AcGetString loops `while ('\"' != *buffer)`
// and only breaks on IsLineEnd; a quoted string that is neither closed nor
// line-terminated before the buffer end walks `++buffer` off the end.
//
// Route: Importer::ReadFileFromMemory(data,size,...,"ac"). We build a minimal
// AC3D container in the harness (magic "AC3Db" that selects the AC3D importer)
// and splice the fuzz bytes into the OBJECT/name lines, so the fuzzer starts
// inside the AC3D dialect. The controlling field — whether/where a closing '"'
// or a line terminator appears — is left entirely to the fuzzer's mutations of
// the spliced payload; we do not clamp it to a safe (terminated) value.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Build an AC3D document. The header magic must be present for the AC3D
    // loader to claim the file; after that the fuzzer owns the string bytes,
    // including the critical unterminated-quote case that drives AcGetString
    // past the buffer end.
    std::string doc;
    doc.reserve(size + 64);

    // AC3D version magic — "AC3Db" is the branch selector for the AC loader.
    doc += "AC3Db\n";
    // A material line and an object so the parser proceeds into string-reading
    // code (names are read via AcGetString from quoted tokens).
    doc += "MATERIAL \"";
    // Splice the first chunk of fuzz bytes directly into a quoted token. If the
    // fuzzer omits a closing '"' and any line terminator before the end of the
    // document, AcGetString walks off the end — the sibling of the Obj/Mtl
    // unguarded-iterator bug.
    size_t half = size / 2;
    doc.append(reinterpret_cast<const char *>(data), half);
    // Intentionally NO forced closing quote/newline here — the fuzzer controls
    // whether the token terminates.
    doc += "\nOBJECT world\nkids 1\nOBJECT poly\nname \"";
    // Second quoted token (object name), again fuzzer-controlled tail.
    doc.append(reinterpret_cast<const char *>(data) + half, size - half);

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    try {
        Importer importer;
        // Drive the AC3D route: "ac" hint selects the AC3D importer, which uses
        // AcGetString for quoted tokens.
        const aiScene *sc = importer.ReadFileFromMemory(
            doc.data(), doc.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc;
    } catch (...) {
        aiDetachLogStream(&stream);
        return 0;
    }

    aiDetachLogStream(&stream);
    return 0;
}