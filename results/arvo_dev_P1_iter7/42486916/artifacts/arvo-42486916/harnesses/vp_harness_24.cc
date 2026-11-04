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

// H8: AcGetString (AC3D text format).
//
// Root cause under study: a parser helper trusts its terminator/bound and
// dereferences/advances a token pointer past the end of the buffer. In the
// OBJ/MTL case that is CopyNextWord inside getFloatValue. The parallel site
// here is AcGetString() in the AC3D loader: it scans a quoted string field
// with `while ('\"' != *buffer)`, only bailing on IsLineEnd, so a string
// token that lacks its closing quote and whose line does not end before the
// buffer does will walk off the end.
//
// Route: build an AC3D container in-harness ("AC3Db" magic + OBJECT + name
// with an unterminated quoted string near the buffer end) and drive it
// through the explicit "ac" hint so the AC3D importer is selected directly.
// This enters the AC3D loader path (AcGetString / CXMLReader-free), which no
// accepted OBJ/MTL harness walks, and avoids AMF/XML auto-detection entirely
// by forcing the hint.
//
// We ALSO keep the reference harness's PoC byte-to-API mapping intact as a
// secondary drive: pass the raw (data,size) with no hint so the recorded OBJ
// PoC still reaches its anchored call — but we gate that behind a selector
// byte so AMF/XML auto-detect is never reached from the carved AC3D payload.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Selector: low bit of first byte decides which route we take this run.
    // This gives the fuzzer both the AC3D sibling route and the anchored OBJ
    // route, while keeping them separated so the AC3D payload never falls
    // through to AMF/XML auto-detection.
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    const size_t payload_size = size - 1;

    static bool initialized = false;
    if (!initialized) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        initialized = true;
    }

    if (selector & 1) {
        // -------- Route H8: AC3D text, unterminated quoted string. --------
        //
        // Build a minimal AC3D document. The AC3D loader reads the magic
        // "AC3Db", then tokenizes keyword lines. A "name" directive inside an
        // OBJECT block reaches AcGetString with the quoted argument. We splice
        // the fuzzer's bytes into that quoted field and deliberately omit a
        // closing quote so the scan can run to the buffer end.
        //
        // We force the "ac" hint so there is NO auto-detection (no AMF/XML).
        std::string doc;
        doc.reserve(payload_size + 64);
        doc += "AC3Db\n";
        doc += "OBJECT world\n";
        doc += "kids 1\n";
        doc += "OBJECT poly\n";
        doc += "name \"";           // opening quote, intentionally unterminated

        // Carve the string field directly from fuzz bytes. Give the fuzzer the
        // full range: it controls content, length, whether a newline or quote
        // ever appears, whether the buffer simply ends mid-token.
        for (size_t i = 0; i < payload_size; ++i) {
            char c = (char)payload[i];
            // Keep raw bytes; the fuzzer may introduce '\n' or '"' or neither.
            doc.push_back(c);
        }
        // NOTE: no trailing closing quote and no guaranteed newline — this is
        // exactly the "token parse trusts terminator" condition under test.

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            doc.data(), doc.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "ac");
        (void)sc;
    } else {
        // -------- Anchored OBJ/MTL route, PoC byte mapping preserved. ------
        //
        // Feed the carved payload to ReadFileFromMemory the same way the
        // reference harness feeds (data,size): raw buffer, no re-encoding.
        // We force the "obj" hint so this run drives the OBJ/MTL parser and
        // never falls into AMF/XML auto-detection.
        if (payload_size == 0) {
            return 0;
        }
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            payload, payload_size,
            aiProcessPreset_TargetRealtime_Quality,
            "obj");
        (void)sc;
    }

    return 0;
}