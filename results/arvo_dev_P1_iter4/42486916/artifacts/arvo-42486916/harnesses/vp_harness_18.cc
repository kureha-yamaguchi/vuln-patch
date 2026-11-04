#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H4: drive ObjFileMtlImporter::getColorRGBA via an OBJ 'mtllib' whose
// material buffer ends mid-color (Ka/Kd/Ks/Ke/Tf with partial components).
// Primary driver is the C API aiImportFileFromMemoryWithProperties, a public
// entry point no accepted harness uses, giving a distinct route into the
// region. We also run an oracle on a well-formed color buffer.

static void run_mem(const char *buf, size_t len, const char *hint) {
    // route via the C property-store API (distinct public entry point)
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        buf, (unsigned int)len, aiProcessPreset_TargetRealtime_Quality,
        hint, nullptr);
    if (sc) {
        aiReleaseImport(sc);
    }
}

// Oracle: parse a well-formed single-material OBJ+MTL fallback; if the scene
// comes back with a material we can check that diffuse components read back as
// the finite values we wrote. We only trap on a clearly-wrong (non-finite or
// absurd) reconstruction, which any correct parser must avoid.
static bool is_finite_f(float v) {
    // NaN != NaN; inf comparisons
    return (v == v) && (v < 1e30f) && (v > -1e30f);
}

static void oracle_wellformed_color() {
    // A complete OBJ that, through the mtllib fallback mechanism, exercises a
    // full Kd color line with three finite components.
    static const char obj[] =
        "mtllib m\n"
        "newmtl mat0\n"
        "Kd 0.25 0.5 0.75\n"
        "Ka 0.1 0.2 0.3\n"
        "Ks 0.4 0.5 0.6\n"
        "v 0.0 0.0 0.0\n"
        "v 1.0 0.0 0.0\n"
        "v 0.0 1.0 0.0\n"
        "f 1 2 3\n";

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        obj, sizeof(obj) - 1, aiProcessPreset_TargetRealtime_Quality, "obj");
    if (!sc) {
        return; // library rejected it; nothing to assert
    }
    for (unsigned i = 0; i < sc->mNumMaterials; ++i) {
        aiMaterial *mat = sc->mMaterials[i];
        if (!mat) continue;
        aiColor3D col(0.f, 0.f, 0.f);
        if (AI_SUCCESS == mat->Get(AI_MATKEY_COLOR_DIFFUSE, col)) {
            if (!is_finite_f(col.r) || !is_finite_f(col.g) || !is_finite_f(col.b)) {
                fprintf(stderr,
                    "[oracle:color-finite] diffuse color read back non-finite: "
                    "(%g,%g,%g)\n", col.r, col.g, col.b);
                std::abort();
            }
        }
    }
    // sc owned by importer; do not release
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
        oracle_wellformed_color();
    }

    if (size == 0) {
        return 0;
    }

    // --- Build the H4 container: an OBJ buffer whose 'm...' line triggers
    // getMaterialLib, followed by a color directive whose color is truncated.
    //
    // We keep the PoC's byte-to-API mapping intact: the fuzzer's bytes become
    // the tail/content of the buffer we hand to ReadFileFromMemory, so a
    // mutated PoC still exercises the same parse. We prepend a fixed OBJ
    // prologue that steers the MTL color branch (Kd/Ka/Ks/Ke/Tf) before the
    // raw fuzz payload, so the parser starts inside the right dialect.

    // Choose the color directive letter-pair from the first fuzz byte so the
    // fuzzer owns which color branch (ambient/diffuse/specular/emissive/transp)
    // getColorRGBA is reached through.
    const char *dirs[] = {
        "Ka", "Kd", "Ks", "Ke", "Tf", "Kd", "Ka", "Ks"
    };
    const char *dir = dirs[data[0] & 7];

    // The remaining fuzz bytes become the color operands (possibly truncated,
    // containing NULs, missing newline, etc.) — the whole range is given to
    // the fuzzer, nothing clamped.
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    std::vector<char> buf;
    buf.reserve(payload_len + 64);

    // OBJ-level: a 'mtllib' line so parseFile -> getMaterialLib runs, and a
    // newmtl so m_pCurrentMaterial is set before the color directive.
    static const char prologue[] = "mtllib m\nnewmtl x\n";
    buf.insert(buf.end(), prologue, prologue + (sizeof(prologue) - 1));

    // Color directive followed by exactly one space then the raw fuzz bytes.
    buf.push_back(dir[0]);
    buf.push_back(dir[1]);
    buf.push_back(' ');
    buf.insert(buf.end(), payload, payload + payload_len);
    // deliberately NO trailing newline added — truncation is part of the test.

    // Drive through the distinct C API entry point.
    run_mem(buf.data(), buf.size(), "obj");

    // Also drive a variant where the directive is the very last meaningful
    // content (color line ends immediately), probing the end-of-buffer
    // assumption getColorRGBA shares with getFloatValue.
    {
        std::vector<char> buf2;
        static const char pro2[] = "mtllib m\nnewmtl x\n";
        buf2.insert(buf2.end(), pro2, pro2 + (sizeof(pro2) - 1));
        buf2.push_back(dir[0]);
        buf2.push_back(dir[1]);
        // single space then whatever the fuzzer left as the first payload byte,
        // then nothing — a color line that ends mid-first-component.
        if (payload_len > 0) {
            buf2.push_back(' ');
            buf2.push_back((char)payload[0]);
        } else {
            buf2.push_back(' ');
        }
        run_mem(buf2.data(), buf2.size(), "obj");
    }

    return 0;
}