#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H8: AcGetString — AC3D text container parallel site.
//
// Root cause under study: a text/buffer parser that advances a cursor and
// dereferences *buffer in a loop keyed only on a terminator byte ('"') or a
// line-end, assuming the buffer is NUL-terminated or line-terminated before
// the real end of data. AcGetString in the AC3D loader does exactly that:
// it walks forward looking for a closing '"' and only bails on IsLineEnd,
// never on the actual end of the input buffer. An AC3D file whose quoted
// string runs to EOF with no closing quote and no line-end drives the cursor
// past the end of the backing store — the same unchecked-end-iterator
// assumption as getFloatValue/CopyNextWord in the OBJ MTL path.
//
// Route: Importer::ReadFileFromMemory with hint "ac" so the AC3D importer is
// selected via MemoryIOSystem, driving a NEW public entry path (AC loader)
// that no accepted harness in this set exercises.
//
// ANCHOR: the raw PoC bytes are still handed to ReadFileFromMemory verbatim
// (same data/size, no re-encoding, no length prefix) on every call, so the
// recorded OBJ-mtllib PoC still reaches its original site. We just drive the
// SAME bytes through the AC3D dialect as well, before returning, so on the
// fixed build the whole harness runs and the fuzzer explores the AC route.

static void run_once(Importer &imp, const void *buf, size_t len, const char *hint) {
    const aiScene *sc = imp.ReadFileFromMemory(
        buf, len, aiProcessPreset_TargetRealtime_Quality, hint);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    static aiLogStream stream;
    if (!inited) {
        stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) {
        return 0;
    }

    // --- ANCHOR: feed the raw PoC bytes exactly as the reference harness does.
    // This preserves the PoC's byte-to-API mapping so the seeded crash still
    // reaches its original site on the vulnerable build. hint = nullptr, same
    // as the reference harness.
    {
        Importer importer;
        run_once(importer, data, size, nullptr);
    }

    // --- EXPLORE: build an AC3D text container in the harness and splice the
    // fuzz bytes into the quoted-string field, where AcGetString walks.
    //
    // The AC3D loader is selected by the "ac" hint. Emit the fixed magic
    // header "AC3Db" that makes the library take the AC3D branch, then an
    // OBJECT line and a 'name' token whose quoted string is made out of the
    // fuzz bytes. We deliberately leave the string UNTERMINATED at EOF (no
    // closing '"' and no newline) for a large fraction of inputs so the
    // AcGetString cursor is driven to the end of the buffer with the stated
    // assumption violated. We do NOT clamp the controlling field — the fuzzer
    // owns the full byte range of the string payload and the buffer length.
    {
        std::vector<char> ac;
        const char *hdr =
            "AC3Db\n"
            "MATERIAL \"\" rgb 1 1 1 amb 1 1 1 emis 0 0 0 spec 1 1 1 shi 1 trans 0\n"
            "OBJECT world\n"
            "kids 1\n"
            "OBJECT poly\n"
            "name \"";
        ac.insert(ac.end(), hdr, hdr + std::strlen(hdr));

        // Splice fuzz bytes directly into the quoted-string field. Use the
        // first byte to decide whether to terminate the string, so the fuzzer
        // can reach both the terminated and the run-to-EOF (vulnerable) states.
        bool terminate = (data[0] & 1) != 0;

        // Payload is the whole fuzz buffer (after the control byte) spliced in.
        // Strip NUL bytes so a mid-payload NUL does not short-circuit the text
        // parser before the cursor can run off the end.
        for (size_t i = 1; i < size; ++i) {
            char c = (char)data[i];
            if (c == '\0') c = ' ';
            // keep closing quotes/newlines only if the fuzzer produced them;
            // we do not inject our own unless 'terminate' is set.
            ac.push_back(c);
        }

        if (terminate) {
            // Provide a closing quote and the rest of a minimal valid-ish body
            // so some inputs drive the loader further instead of stopping here.
            const char *tail =
                "\"\n"
                "loc 0 0 0\n"
                "numvert 0\n"
                "numsurf 0\n"
                "kids 0\n";
            ac.insert(ac.end(), tail, tail + std::strlen(tail));
        }
        // else: leave the quoted string unterminated at EOF — this is the
        // AcGetString unchecked-end-iterator case under investigation.

        Importer importer;
        run_once(importer, ac.data(), ac.size(), "ac");
    }

    return 0;
}