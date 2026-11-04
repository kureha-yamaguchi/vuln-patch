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

// The magic filename assimp uses for in-memory input. When an OBJ names this
// as its mtllib, the SAME in-memory buffer gets re-opened and parsed as an
// MTL file. That re-parse drives ObjFileMtlImporter::load() over our bytes,
// so a tail ending in 'd' / 'di' / 'dis' exercises the H2 displacement-map
// detection branch:  *(m_DataIt+1)=='i' && *(m_DataIt+2)=='s' && *(m_DataIt+3)=='p'
// which dereferences past m_DataItEnd on a truncated line.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // Need at least a couple of control bytes.
    if (size < 2) return 0;

    // Carve a control byte selecting how long the terminal 'd' tail is,
    // and keep the rest of the fuzz bytes as free material payload.
    const uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build an in-memory OBJ whose mtllib points at the magic filename, so the
    // same buffer is reparsed as MTL. Everything after the mtllib line is
    // fuzzer-owned material content; we force the buffer to END on a terminal
    // 'd' token (optionally 'di'/'dis') with NO trailing newline, violating the
    // "data remains after the directive char" assumption in the 'd' branch.
    std::string buf;
    buf.reserve(payloadLen + 64);

    // The mtllib directive naming the magic in-memory file.
    buf += "mtllib ";
    buf += kMagic;
    buf += "\n";

    // Splice fuzzer bytes as raw material lines. Let mutations vary these;
    // do NOT sanitize or clamp them.
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Ensure the material parser's switch lands on 'd' at the very tail with no
    // terminator afterwards. Start a fresh line so skipLine lands us here, then
    // emit the controlled terminal token.
    buf += "\nnewmtl m\n";
    switch (sel & 0x03) {
        case 0: buf += "d";   break;  // bare 'd' at EOB -> *(it+1..3) past end
        case 1: buf += "di";  break;  // 'di'           -> *(it+2..3) past end
        case 2: buf += "dis"; break;  // 'dis'          -> *(it+3) past end
        case 3: buf += "disp"; break; // full 'disp' -> getTexture() on empty tail
    }
    // Deliberately NO trailing newline: the buffer ends immediately after the
    // directive so the end-of-buffer guard the fix would add is what we probe.

    try {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    } catch (...) {
        return 0;
    }

    return 0;
}