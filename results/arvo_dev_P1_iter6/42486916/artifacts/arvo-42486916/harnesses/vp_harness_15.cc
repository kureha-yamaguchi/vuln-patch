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

// H8: AcGetString in code/AssetLib/AC/ACLoader.cpp.
//
// Root cause (parallel site): AcGetString advances the buffer and
// dereferences *buffer in a loop keyed only on '"' and IsLineEnd,
// assuming NUL-termination / line-end occurs before the real end of
// data. An AC3D file whose quoted string runs to the very end of the
// buffer with no closing quote and no line end walks the iterator past
// the end of the backing memory -- the same unchecked-end-iterator
// assumption that getFloatValue / CopyNextWord make in the OBJ MTL path.
//
// Route: Importer::ReadFileFromMemory with hint "ac", feeding an AC3D
// text container ("AC3Db" magic) whose OBJECT/name token ends in an
// unterminated quoted string at EOF. This is a different public call
// shape (non-null pHint selecting the AC importer) and reaches region
// functions (the AC3D loader, AcGetString, IsLineEnd) that no accepted
// harness in this set exercises.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) {
        return 0;
    }

    // Build an AC3D text container in the harness. The magic "AC3Db"
    // header makes the AC importer take its parse branch; the fuzzer owns
    // everything after it, including the quoted-string bytes and the
    // buffer length. We deliberately do NOT append any closing quote,
    // line end, or NUL terminator after the fuzz payload: the backing
    // memory ends exactly where the fuzz bytes end, so a quoted string
    // that opens near EOF drives AcGetString's unchecked loop past the
    // end of the MemoryIOSystem buffer.

    // Fixed header that selects the AC3D dialect.
    static const char kMagic[] = "AC3Db\n";
    const size_t magicLen = sizeof(kMagic) - 1;

    // Scaffold: an OBJECT world line followed by a 'name' token whose
    // argument is an opening quote. The remaining fuzz bytes become the
    // (deliberately unterminated) string contents.
    //
    // Carve one control byte that decides how the fuzz payload is spliced
    // into the string field, so libFuzzer can explore where the quote
    // sits relative to EOF without us clamping it to a "safe" value.
    const uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    std::vector<char> buf;
    buf.reserve(magicLen + 64 + payloadLen);
    buf.insert(buf.end(), kMagic, kMagic + magicLen);

    static const char kObject[] = "OBJECT world\nname \"";
    const size_t objLen = sizeof(kObject) - 1;

    // Variant selection on the low bits of the control byte:
    //   0: name token's quoted string runs straight into the fuzz payload
    //      and ends at EOF with no closing quote (primary H8 trigger).
    //   1: inject the payload before the quote so a later quoted field
    //      (kids/numvert/texture names) ends at EOF.
    //   2: use the payload as a raw tail after a bare opening quote on a
    //      'texture' line.
    //   3: splice payload directly after magic (fuzzer-driven dialect
    //      discovery), still unterminated.
    switch (ctrl & 3) {
        case 0: {
            buf.insert(buf.end(), kObject, kObject + objLen);
            buf.insert(buf.end(), payload, payload + payloadLen);
            // no closing quote, no newline, no NUL -> runs to EOF
        } break;
        case 1: {
            static const char kPre[] = "OBJECT world\n";
            buf.insert(buf.end(), kPre, kPre + (sizeof(kPre) - 1));
            buf.insert(buf.end(), payload, payload + payloadLen);
            static const char kName[] = "\nname \"";
            buf.insert(buf.end(), kName, kName + (sizeof(kName) - 1));
            // opening quote at EOF
        } break;
        case 2: {
            static const char kTex[] = "OBJECT poly\ntexture \"";
            buf.insert(buf.end(), kTex, kTex + (sizeof(kTex) - 1));
            buf.insert(buf.end(), payload, payload + payloadLen);
        } break;
        default: {
            buf.insert(buf.end(), payload, payload + payloadLen);
        } break;
    }

    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc;
    }

    // Also drive the raw fuzz bytes through the AC importer unchanged, so
    // mutations that already look like valid AC3D (without our scaffold)
    // still reach the loader directly.
    {
        Importer importer2;
        const aiScene *sc2 = importer2.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality, "ac");
        (void)sc2;
    }

    return 0;
}