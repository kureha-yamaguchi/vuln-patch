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

using namespace Assimp;

// Build an AC3D text container in which the fuzzer owns the bytes that follow
// an opening quote. AcGetString walks `buffer` until it sees '"' or a line end
// and never consults the real end of the data. Each scaffold puts a different
// AC3D string-taking token in front of the fuzz bytes.
static std::string BuildAc3d(uint8_t sel, const uint8_t *payload, size_t plen) {
    std::string out = "AC3Db\n";
    switch (sel% 4) {
        case 0:
            // OBJECT with a name token; name is read via AcGetString.
            out += "OBJECT world\n";
            out += "name \"";
            break;
        case 1:
            // A single poly object whose name quote runs to EOF.
            out += "OBJECT poly\n";
            out += "name \"";
            break;
        case 2:
            // texture token also parses a quoted string.
            out += "OBJECT poly\n";
            out += "texture \"";
            break;
        default:
            // data token then a name string.
            out += "OBJECT group\n";
            out += "data \"";
            break;
    }
    // Append fuzzer-owned bytes verbatim, but strip NUL / '"' / newline so the
    // string does NOT get a legitimate terminator and runs toward the buffer
    // end — exercising the unchecked-end-iterator assumption in AcGetString.
    for (size_t i = 0; i < plen; ++i) {
        char c = (char)payload[i];
        if (c == '\0' || c == '"' || c == '\n' || c == '\r') {
            // Map forbidden terminators to a benign printable char so the loop
            // in AcGetString keeps advancing toward the end of the buffer.
            c = (char)('A' + (payload[i] & 0x1F));
        }
        out.push_back(c);
    }
    // NOTE: deliberately NO closing quote and NO trailing newline.
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    static bool inited = false;
    if (!inited) {
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 1) {
        return 0;
    }

    // Carve a selector byte; the rest is the fuzzer-owned string payload that
    // is spliced right after the opening quote so it runs to EOF unterminated.
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    std::string ac = BuildAc3d(sel, payload, plen);

    // Drive the AC3D text parser (new route: hint "ac") through the real public
    // in-memory API. AcGetString is reached from the AC3D loader's object/name
    // parsing; its quoted-string walk assumes a terminator before the real end
    // of the data, the same unchecked-end assumption as the OBJ MTL path.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        ac.data(), ac.size(),
        aiProcessPreset_TargetRealtime_Quality, "ac");
    (void)sc;

    return 0;
}