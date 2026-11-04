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

// AI_MEMORYIO_MAGIC_FILENAME resolves the mtllib name back to the same
// in-memory input buffer, so the OBJ bytes are re-parsed as MTL.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a selector byte to decide which color directive to emit.
    if (size < 1) {
        return 0;
    }

    // Carve the color-directive selector from the first byte. These are the
    // H2 color sinks in ObjFileMtlImporter::load():
    //   Ka -> ambient, Kd -> diffuse, Ks -> specular, Ke -> emissive,
    //   Tf -> transparent  (via getColorRGBA on nullptr m_pCurrentMaterial)
    const char *directive;
    switch (data[0] % 5u) {
        case 0: directive = "Ka"; break;
        case 1: directive = "Kd"; break;
        case 2: directive = "Ks"; break;
        case 3: directive = "Ke"; break;
        default: directive = "Tf"; break;
    }

    // The rest of the fuzz bytes become the color components / line payload.
    // Give libFuzzer the whole range: do NOT clamp to valid floats; the point
    // is to let getColorRGBA/CopyNextWord/fast_atof see arbitrary content while
    // m_pCurrentMaterial is still null.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the self-referential OBJ container in the harness:
    //
    //   <directive> <fuzz-controlled components>\n
    //   \0                       <- keeps buffer contents but ends the color line
    //   mtllib $$$___magic___$$$\n
    //
    // When parseFile hits the mtllib line it opens the magic name, which the
    // MemoryIOSystem resolves back to THIS same buffer. ObjFileMtlImporter then
    // parses from the start: the very first MTL line is the color directive,
    // reached before any newmtl ran createMaterial(), so m_pCurrentMaterial is
    // still nullptr when getColorRGBA writes through it.
    std::vector<char> buf;
    buf.reserve(payloadLen + 64);

    // First line: color directive + a space, then the fuzzed component bytes.
    buf.push_back(directive[0]);
    buf.push_back(directive[1]);
    buf.push_back(' ');
    for (size_t i = 0; i < payloadLen; ++i) {
        char c = static_cast<char>(payload[i]);
        // Keep the color directive on one logical line until we choose to end
        // it: suppress embedded newlines from the fuzzer in the first segment
        // so the color branch is what the MTL parser sees first. A NUL still
        // acts as a hard stop within getColorRGBA/CopyNextWord's view.
        if (c == '\n' || c == '\r') {
            c = ' ';
        }
        buf.push_back(c);
    }
    buf.push_back('\n');

    // Explicit NUL (mirrors the PoC's inline NUL) — exercises the token/line
    // terminator-trust assumption shared with getColorRGBA's CopyNextWord.
    buf.push_back('\0');

    // Self-referential material library pointing at the memory magic name.
    static const char mtlDirective[] = "mtllib ";
    for (size_t i = 0; i < sizeof(mtlDirective) - 1; ++i) {
        buf.push_back(mtlDirective[i]);
    }
    for (const char *p = kMagic; *p; ++p) {
        buf.push_back(*p);
    }
    buf.push_back('\n');

    // ObjFileImporter rejects files below ObjMinSize; pad with a comment line
    // so the container is always large enough regardless of fuzz length.
    static const char pad[] = "# assimp obj self-ref color variant\n";
    for (size_t i = 0; i < sizeof(pad) - 1; ++i) {
        buf.push_back(pad[i]);
    }

    // Initialise the library's default log stream once, matching the reference
    // harness setup, but attach/detach per-input is cheap enough.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Importer importer;
        // Same bytes-to-API mapping as the reference harness: hand the raw
        // buffer straight to ReadFileFromMemory with the "obj" hint so the OBJ
        // importer is selected and drives parseFile -> getMaterialLib ->
        // ObjFileMtlImporter::load -> getColorRGBA (the H2 sink), a route no
        // accepted harness enters (they stop at getFloatValue / getTexture).
        importer.ReadFileFromMemory(buf.data(), buf.size(),
                                    aiProcessPreset_TargetRealtime_Quality,
                                    "obj");
    }

    aiDetachLogStream(&stream);
    return 0;
}