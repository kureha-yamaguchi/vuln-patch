#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// The reference harness feeds (data,size) straight into ReadFileFromMemory
// with a null hint. The recorded PoC is a complete OBJ that self-references
// itself as the MTL via 'mtllib $$$___magic___$$$'. We keep that exact
// byte-to-API mapping as the anchor so the seeded PoC still crashes, and
// explore around it by ALSO constructing a color-RGBA (H2) variant OBJ
// built in-harness whose MTL section (the same self-referencing buffer)
// begins with a color keyword before any 'newmtl'.

static void runOnce(const uint8_t *buf, size_t len) {
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf, len, aiProcessPreset_TargetRealtime_Quality, nullptr);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- ANCHOR: exact reference byte-to-API mapping ---
    // Feed the raw (data,size) with a null hint, just like assimp_fuzzer.cc.
    // This preserves the recorded PoC's path verbatim.
    runOnce(data, size);

    // --- EXPLORE (H2): color-RGBA keyword before any 'newmtl' ---
    // Build an OBJ that re-opens itself as the MTL via the memory-IO magic
    // filename, and whose MTL content's first material-property line is a
    // color keyword. getColorRGBA() then dereferences a NULL current
    // material. The fuzzer owns the color components and the keyword letter.
    //
    // The MemoryIOSystem magic filename literal (AI_MEMORYIO_MAGIC_FILENAME)
    // is not exposed via the public include set, so we spell it out here.
    static const char *kMagic = "$$$___magic___$$$";

    // Carve a keyword selector from the first byte: 'a','d','s','e' -> Ka/Kd/Ks/Ke,
    // anything else -> Tf (transparent). All go through getColorRGBA on a
    // potentially-NULL material.
    char sel = (char)(data[0] % 5);
    std::string keyword;
    switch (sel) {
        case 0: keyword = "Ka"; break;
        case 1: keyword = "Kd"; break;
        case 2: keyword = "Ks"; break;
        case 3: keyword = "Ke"; break;
        default: keyword = "Tf"; break;
    }

    // Carve the three color components from fuzz bytes (as raw text), giving
    // libFuzzer the full range of values. Treat remaining bytes as payload.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    std::string obj;
    obj.reserve(64 + payloadLen);

    // OBJ line that re-references the same buffer as the MTL.
    obj += "mtllib ";
    obj += kMagic;
    obj += "\n";

    // The color-property line BEFORE any 'newmtl'. Splice fuzz payload bytes
    // into the numeric fields so the fuzzer controls them.
    obj += keyword;
    obj += " ";
    // Append up to a few payload bytes verbatim as the component text. Keep
    // them raw so mutations reach fast_atof / CopyNextWord directly.
    size_t take = payloadLen < 24 ? payloadLen : 24;
    for (size_t i = 0; i < take; ++i) {
        char c = (char)payload[i];
        // avoid embedded NUL cutting the std::string short; map to space
        if (c == '\0') c = ' ';
        obj += c;
    }
    obj += "\n";

    // Also append the rest of the payload as free-form trailing lines so
    // mutations can grow additional pre-newmtl property lines (Ns/Ni/illum/
    // map_/bump/refl/disp) exercising sibling branches too.
    if (payloadLen > take) {
        obj.append(reinterpret_cast<const char *>(payload + take),
                   payloadLen - take);
    }

    runOnce(reinterpret_cast<const uint8_t *>(obj.data()), obj.size());

    return 0;
}