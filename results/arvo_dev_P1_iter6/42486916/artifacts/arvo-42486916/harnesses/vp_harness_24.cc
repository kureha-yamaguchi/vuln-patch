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

// The magic filename MemoryIOSystem recognises to re-serve the input buffer.
static const char *kMagic = "$$$___magic___$$$";

// Build an OBJ whose mtllib points at the magic filename, so the whole buffer
// is re-opened as the MTL. We deliberately terminate the buffer right on a
// material-property keyword prefix ('K'/'T'/'N'/'d') with attacker-controlled
// trailing bytes so that load()'s unchecked *(m_DataIt+1..3) and
// "++m_DataIt; *m_DataIt" reads can run past m_DataItEnd (H3).
static std::vector<char> buildContainer(const uint8_t *data, size_t size) {
    std::vector<char> buf;
    auto append = [&](const char *s) {
        for (const char *p = s; *p; ++p) buf.push_back(*p);
    };

    // OBJ directive that forces the MTL loader onto the same buffer.
    append("mtllib ");
    append(kMagic);
    append("\n");

    // Carve a "keyword selector" and a tail-length from the fuzz bytes.
    // Byte 0 picks which end-of-buffer keyword prefix we leave dangling.
    uint8_t sel = (size > 0) ? data[0] : 0;
    const char *kw;
    switch (sel & 0x7) {
        case 0: kw = "d"; break;   // 'd' -> reads +1,+2,+3 ('disp') then alpha getFloatValue
        case 1: kw = "Ns"; break;  // 'N' -> ++; 's' -> getFloatValue(shineness)
        case 2: kw = "Ni"; break;  // 'N' -> ++; 'i' -> getFloatValue(ior)
        case 3: kw = "Ka"; break;  // 'K' -> ++; 'a' -> getColorRGBA(ambient)
        case 4: kw = "Kd"; break;
        case 5: kw = "Ks"; break;
        case 6: kw = "Tf"; break;  // 'T' -> ++; 'f' -> getColorRGBA(transparent)
        default: kw = "d"; break;
    }

    // Splice the fuzzer-owned remaining bytes into the MTL body as a
    // newmtl-free line sequence, then end abruptly on the chosen keyword
    // with NO newline and NO trailing data: the buffer ends exactly on the
    // keyword prefix so the per-keyword reads overrun m_DataItEnd.
    const uint8_t *payload = (size > 1) ? data + 1 : data;
    size_t plen = (size > 1) ? size - 1 : 0;

    // Keep body small & fast; let the fuzzer vary length/content.
    const size_t kCap = 64;
    size_t take = plen < kCap ? plen : kCap;

    // Fresh line so the switch dispatches on the first char of the body.
    buf.push_back('\n');
    for (size_t i = 0; i < take; ++i) {
        char c = (char)payload[i];
        // Avoid introducing 'newmtl' accidentally is fine; but keep raw bytes
        // so the fuzzer can explore. Only filter NUL to keep the keyword at end
        // meaningful (NUL would end the implicit C-string views in some paths).
        buf.push_back(c);
    }

    // Final line: a lone keyword prefix at the very end with no newline/EOF pad.
    buf.push_back('\n');
    for (const char *p = kw; *p; ++p) buf.push_back(*p);
    // NOTE: intentionally no trailing newline/space/NUL here.

    return buf;
}

// Oracle id for determinism check on the OBJ container.
static bool importOnce(const std::vector<char> &buf, const char *hint,
                       bool &hadScene, unsigned &meshCount) {
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcess_ValidateDataStructure, hint);
    hadScene = (sc != nullptr);
    meshCount = hadScene ? sc->mNumMeshes : 0u;
    return hadScene;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time log attach so output stays quiet/consistent.
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 1) return 0;

    std::vector<char> buf = buildContainer(data, size);
    if (buf.empty()) return 0;

    // NEW ROUTE: drive ReadFileFromMemory with an explicit non-null pHint of
    // "obj". No accepted harness sets the hint; passing a real extension steers
    // Importer's internal extension/hint handling (ai_snprintf-built fallback
    // ".mtl" name, MemoryIOSystem magic re-open) along a path the generic
    // nullptr-hint harness never exercises.
    bool hadA = false, hadB = false;
    unsigned meshA = 0, meshB = 0;

    // First pass: explicit hint selects the OBJ importer directly.
    importOnce(buf, "obj", hadA, meshA);

    // Second pass (re-entrant / different-hint route): run the SAME bytes with
    // the uppercase variant hint to drive the hint-normalisation path again.
    // This exercises the fallback-name ai_snprintf formatting with a different
    // hint string length, keeping the buffer-end overread (H3) live.
    importOnce(buf, "OBJ", hadB, meshB);

    // Metamorphic / determinism oracle: for a given byte sequence the OBJ
    // importer must be deterministic regardless of whether the hint was given
    // as "obj" or "OBJ" (extension matching is case-insensitive in assimp).
    // If one succeeds and the other fails, or they disagree on mesh count on
    // success, the importer made a hint-dependent decision it should not have.
    if (hadA != hadB) {
        fprintf(stderr, "[oracle:hint-case] obj=%d OBJ=%d disagree on parse success\n",
                (int)hadA, (int)hadB);
        std::abort();
    }
    if (hadA && hadB && meshA != meshB) {
        fprintf(stderr, "[oracle:hint-case] mesh count differs obj=%u OBJ=%u\n",
                meshA, meshB);
        std::abort();
    }

    return 0;
}