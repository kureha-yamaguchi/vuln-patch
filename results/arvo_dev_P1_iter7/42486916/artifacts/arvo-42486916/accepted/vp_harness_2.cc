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

// The memory-IO magic filename; mtllib pointing at this re-parses the OBJ
// buffer itself as an MTL file. This is the self-reference enabler the PoC
// exploits. We reconstruct it here rather than hard-coding the PoC bytes.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time silence of logging; keep per-input work tiny.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Need at least a few bytes to carve the color selector + components.
    // But we must also keep the reference harness's byte-to-API mapping so
    // the recorded PoC remains a valid seed: the simplest way to honor that
    // is to also append the raw (data,size) verbatim into the buffer we feed,
    // so the PoC's own 'd 6 ...\0mtllib $$$...' content still participates.
    if (size == 0) {
        return 0;
    }

    // --- Carve the controlling fields for the H2 color branch. ---
    // byte 0 selects which color directive heads the MTL-reparsed buffer.
    // We give libFuzzer the whole range; do not clamp components to "safe".
    uint8_t sel = data[0];

    // The color components (text) come from subsequent bytes, interpreted as
    // raw ASCII so fast_atof sees whatever the fuzzer produces (including
    // garbage / overlong / empty tokens). We copy them verbatim.
    const uint8_t *rest = data + 1;
    size_t restLen = size - 1;

    // Choose the color directive keyword from the selector byte.
    // These are exactly the H2 branches: Ka/Kd/Ks/Ke (getColorRGBA) and Tf.
    const char *directive;
    switch (sel % 5) {
        case 0: directive = "Ka"; break;
        case 1: directive = "Kd"; break;
        case 2: directive = "Ks"; break;
        case 3: directive = "Ke"; break;
        default: directive = "Tf"; break;
    }

    // Build the buffer that will be re-parsed as MTL (via the self-referential
    // mtllib) and ALSO serve as the primary OBJ. The first non-comment line is
    // the color directive -> on the MTL pass this hits getColorRGBA with
    // m_pCurrentMaterial still nullptr (no prior newmtl/usemtl).
    std::vector<char> buf;
    buf.reserve(size + 64);

    // 1) Leading color line with fuzzer-controlled components.
    for (const char *p = directive; *p; ++p) buf.push_back(*p);
    buf.push_back(' ');
    // Append carved component bytes verbatim (as the value text). Stop at a
    // newline if the fuzzer injects one, but otherwise pass through.
    for (size_t i = 0; i < restLen; ++i) {
        char c = (char)rest[i];
        if (c == '\n' || c == '\r') break;
        buf.push_back(c);
    }
    buf.push_back('\n');

    // 2) A NUL byte, mirroring the PoC's structure (the OBJ parser treats the
    //    remainder as further lines; NUL keeps the first line terminated).
    buf.push_back('\0');

    // 3) The self-referential mtllib directive: resolve to the magic memory
    //    filename so the whole buffer is handed back to ObjFileMtlImporter.
    const char *mtllib = "mtllib ";
    for (const char *p = mtllib; *p; ++p) buf.push_back(*p);
    for (const char *p = kMagic; *p; ++p) buf.push_back(*p);
    buf.push_back('\n');

    // 4) Append the raw fuzz payload verbatim so the recorded PoC's own bytes
    //    still participate in the parse (keeps the seed meaningful) and lets
    //    mutations explore both the OBJ-side and MTL-side state.
    for (size_t i = 0; i < size; ++i) buf.push_back((char)data[i]);

    // Drive the real public API exactly as the reference harness does:
    // nullptr hint, in-memory input. On the MTL re-parse, the color branch
    // dereferences the nullptr current material (H2).
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality, nullptr);
    (void)sc;

    // Also exercise the direct, unmodified mapping of the raw PoC bytes so the
    // anchor path is preserved verbatim (same construction the reference
    // harness uses: (data,size), nullptr hint). This guarantees the recorded
    // PoC still reaches the crashing site through its own route.
    Importer importer2;
    const aiScene *sc2 = importer2.ReadFileFromMemory(
        data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);
    (void)sc2;

    return 0;
}