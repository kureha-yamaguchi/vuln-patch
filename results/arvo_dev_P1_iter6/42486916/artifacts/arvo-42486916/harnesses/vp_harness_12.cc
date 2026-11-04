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

// H8: drive the AC3D text container's AcGetString path.
//
// Root cause (shared with the OBJ MTL getFloatValue crash): a text parser that
// walks a buffer assuming NUL-termination / a line-end appears before the real
// end of the data. AcGetString in the AC3D loader advances the cursor on a
// quoted string keyed only on '"' and IsLineEnd, so an unterminated quoted
// string that runs straight to EOF (no closing quote, no line end, no NUL)
// reads past the end of the buffer -- the same unchecked-end-iterator
// assumption as CopyNextWord / getFloatValue in the OBJ MTL path.
//
// Route: Importer::ReadFileFromMemory with hint "ac" and a synthesized AC3D
// buffer whose quoted string field is spliced from the fuzzer-owned bytes.
// MemoryIOSystem hands the buffer back; the AC3D importer parses it.
//
// Anchor: we also run the raw (data,size) through ReadFileFromMemory with no
// hint, exactly as the reference harness does, so the recorded OBJ PoC still
// reaches its known crash site through the anchored call.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- EXPLORE: AC3D container with a quoted string running to EOF ----
    // Build the dialect frame in-harness so the fuzzer starts inside the
    // right branch, and splice the fuzz bytes into the string field.
    {
        // AC3D files begin with the "AC3Db" magic (version 'b').
        // An OBJECT line introduces a name token, whose value is a quoted
        // string parsed by AcGetString. We deliberately open a quote and feed
        // the fuzzer's bytes as the (potentially unterminated) string contents.
        std::string ac;
        ac += "AC3Db\n";
        ac += "OBJECT world\n";
        ac += "kids 1\n";
        ac += "OBJECT poly\n";
        ac += "name \"";          // open quote; closing quote intentionally omitted
        // Splice the fuzzer bytes directly as the quoted-string payload.
        // Give libFuzzer the whole range: no clamping, no forced terminator,
        // no injected '"' or newline -- the point is to let the string run
        // off the end of the buffer.
        if (size > 0) {
            ac.append(reinterpret_cast<const char *>(data), size);
        }
        // Note: we do NOT append a closing quote, line-end or NUL here.

        Importer importer;
        // Hint "ac" selects the AC3D importer; the synthesized buffer carries
        // the dialect so it does not have to be rediscovered.
        importer.ReadFileFromMemory(ac.data(), ac.size(),
                                    aiProcessPreset_TargetRealtime_Quality, "ac");
    }

    // ---- ANCHOR: feed the raw bytes exactly as the reference harness does ----
    // This preserves the recorded PoC's byte-to-API mapping so the known OBJ
    // MTL route is still exercised on the vulnerable build.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}