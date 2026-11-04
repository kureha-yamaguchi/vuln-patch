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

// H1: drive ObjFileMtlImporter::getColorRGBA via a truncated color directive
// (Ka/Kd/Ks/Ke/Tf) at/near the end of the MTL buffer. Route: an OBJ containing
// a 'mtllib' line whose resolved buffer contains a color directive with no (or
// too few) values, so getColorRGBA -> getFloatValue walks the iterator past
// m_DataItEnd. Differs from the recorded PoC which hit the float branch ('d').
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve a selector byte that decides which color directive we emit, and
    // give libFuzzer the whole remaining range to mutate as the directive tail.
    const uint8_t sel = data[0];
    const uint8_t tailLen = data[1];

    // The remainder of the fuzz input is spliced in as free bytes inside the
    // OBJ/MTL body so the fuzzer can explore around the anchor.
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    // Choose the color directive. All of these reach getColorRGBA in load():
    //   'Ka '  ambient     (K branch, 'a')
    //   'Kd '  diffuse     (K branch, 'd')
    //   'Ks '  specular    (K branch, 's')
    //   'Ke '  emissive    (K branch, 'e')
    //   'Tf '  transparent (T branch, 'f')
    // We leave the value side truncated so getFloatValue copies from an
    // iterator that may already be at/past the buffer end.
    const char *directive;
    switch (sel % 5u) {
        case 0: directive = "Ka"; break;
        case 1: directive = "Kd"; break;
        case 2: directive = "Ks"; break;
        case 3: directive = "Ke"; break;
        default: directive = "Tf"; break;
    }

    // Build the in-memory "file". ReadFileFromMemory stores it as
    //   $$$___magic___$$$.obj
    // The 'mtllib' token names the SAME magic file so the MemoryIOSystem
    // resolves it and re-parses the identical buffer as an MTL file -- this is
    // what lets the color directive below actually reach the MTL parser.
    //
    // We make the body a valid-enough OBJ that parseFile takes the 'm'/mtllib
    // branch, then we put a 'newmtl' + color directive sequence so that when
    // the buffer is parsed as MTL a current material exists before the
    // truncated color line.
    std::string body;
    body.reserve(payloadLen + 128);

    // mtllib line pointing at the in-memory magic obj file so the same buffer
    // is loaded as the material library.
    body += "mtllib $$$___magic___$$$.obj\n";

    // Ensure a current material exists when parsed as MTL (newmtl -> 'n','e').
    body += "newmtl m\n";

    // Optionally splice some raw fuzz bytes before the color line so mutations
    // can create partial RGBA states, odd whitespace, embedded NULs, etc.
    // How many of the payload bytes we insert here is itself fuzz-controlled.
    size_t pre = payloadLen ? (static_cast<size_t>(tailLen) % (payloadLen + 1)) : 0;
    if (pre) {
        body.append(reinterpret_cast<const char *>(payload), pre);
        body += '\n';
    }

    // The truncated color directive. We write the directive characters and then
    // only the raw tail from the fuzz bytes (which may be empty, whitespace,
    // partial floats, or garbage) with NO trailing newline -- so the color
    // reader can run off the end of the buffer.
    body += directive;
    if (pre < payloadLen) {
        // append remaining payload as the (possibly absent/partial) value tail
        body.append(reinterpret_cast<const char *>(payload + pre), payloadLen - pre);
    }
    // Deliberately: no newline, no guaranteed value -> truncated color line.

    // The OBJ importer requires a minimum file size; make sure we pass it.
    while (body.size() < 64) {
        body += ' ';
    }

    try {
        static bool inited = false;
        if (!inited) {
            inited = true;
        }

        Importer importer;
        // Hint the dialect explicitly as "obj" so the fuzzer starts inside the
        // right loader instead of rediscovering it; the color branch is the new
        // route (the recorded PoC exercised the 'd' float branch).
        const aiScene *sc = importer.ReadFileFromMemory(
            body.data(), body.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj");
        (void)sc;
    } catch (...) {
        return 0;
    }

    return 0;
}