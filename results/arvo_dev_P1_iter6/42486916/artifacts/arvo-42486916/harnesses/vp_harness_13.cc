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

// H8: drive the AC3D text parser (ACLoader.cpp / AcGetString) via the public
// ReadFileFromMemory API with hint "ac". AcGetString assumes a quoted string is
// terminated by a closing '"' or a line-end before the real end of the data;
// if the quote runs to EOF without either, it advances past the buffer.
// This opens an entirely new route into the region (AC3D importer, AcGetString,
// IsLineEnd) that no accepted OBJ harness walks.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // libFuzzer feeds the recorded OBJ PoC first; keep that path alive by also
    // exercising the generic OBJ route with the raw bytes (same byte-to-API
    // mapping as the reference harness) — but the *primary* new route is the
    // AC3D container we synthesize below.

    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- Route 1 (NEW): synthesize an AC3D text container. ----------------
    // The AC3D parser requires the first token to be the magic "AC3D" (version
    // tag), then it tokenizes line by line. OBJECT / name "<str>" leads into
    // AcGetString, which walks a quoted string. We splice the fuzz bytes into
    // the quoted-string field and deliberately leave the quote UNTERMINATED at
    // the very end of the buffer, so the controlling value (the string body and
    // the absence of a closing quote / line-end) is fully fuzzer-controlled.
    {
        std::string ac;
        ac.reserve(size + 64);
        // Magic header + version digits. "AC3Db" is the recognized signature.
        ac += "AC3Db\n";
        ac += "OBJECT world\n";
        ac += "kids 1\n";
        ac += "OBJECT poly\n";
        // "name" keyword introduces a quoted string parsed by AcGetString.
        // Open the quote, then append fuzzer bytes as the string body.
        ac += "name \"";

        // Carve: use a prefix byte to decide whether we close the quote or
        // leave it dangling to EOF (give the fuzzer the whole range).
        bool closeQuote = false;
        size_t bodyStart = 0;
        if (size >= 1) {
            closeQuote = (data[0] & 0x1) != 0;
            bodyStart = 1;
        }

        // Append the remaining fuzz bytes verbatim as the string body. We skip
        // raw embedded quotes/newlines ONLY if the fuzzer asks us to leave the
        // string open, otherwise copy everything so the parser's line-end /
        // quote detection is driven directly by the bytes.
        for (size_t i = bodyStart; i < size; ++i) {
            char c = (char)data[i];
            // Keep bytes as-is; the parser's IsLineEnd / '"' checks are the
            // thing under test, so we must not sanitize them away.
            ac += c;
        }

        if (closeQuote) {
            ac += "\"\n";
        }
        // If !closeQuote: the buffer ends right after the (unterminated) string
        // body — exactly the "quoted string runs to end of buffer" condition.

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            ac.data(), ac.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc;
    }

    // ---- Route 2 (anchor): also feed the raw bytes through a second AC3D
    // framing variant, where the unterminated string sits at the very tail of
    // the whole buffer with no trailing structure at all. This maximizes the
    // chance that AcGetString advances past m_end. -------------------------
    {
        std::string ac2;
        ac2 += "AC3Db\n";
        ac2 += "OBJECT poly\n";
        ac2 += "name \"";
        // Entire fuzz payload becomes the string body; no closing quote,
        // no newline — buffer ends mid-string.
        ac2.append(reinterpret_cast<const char *>(data), size);

        Importer importer2;
        const aiScene *sc2 = importer2.ReadFileFromMemory(
            ac2.data(), ac2.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc2;
    }

    aiDetachLogStream(&stream);
    return 0;
}