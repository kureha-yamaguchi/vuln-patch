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

// Reach the ObjFileMtlImporter path through the same public API the reference
// harness uses (Importer::ReadFileFromMemory), but EXPLORE around the anchor:
//   - drive the .obj parser with a hint so the MTL-loading code runs;
//   - synthesize sibling-shaped MTL payloads that exercise getFloatValue's
//     siblings (Ns, Ni, d, Ka/Kd/Ks/Ke/Tf color reads, illum model, textures)
//     via an in-memory "mtllib" reference the first importer resolves;
//   - run the whole thing twice (idempotence oracle) to catch state that is
//     not reset between imports.
//
// ROOT CAUSE being interrogated: ObjFileMtlImporter::getFloatValue (and its
// siblings getColorRGBA / getIlluminationModel / getTexture) advance m_DataIt
// with ++m_DataIt and dereference *m_DataIt without re-checking against
// m_DataItEnd after a directive letter. A material line that ends immediately
// after the directive letter (e.g. "Ns" / "Ni" / "d" / "Ka" at buffer end,
// or a NUL-truncated buffer) lets the iterator walk off the end. Any directive
// that steps one or more chars past its switch letter and then reads is a
// sibling of the reported getFloatValue crash.

using namespace Assimp;

// MemoryIOSystem resolves AI_MEMORYIO_MAGIC_FILENAME.<hint> to the passed
// buffer. A "mtllib X" directive makes the parser Open("X") which, under the
// memory IO wrapper used by ReadFileFromMemory, is *not* found -> fallback
// path. To actually drive the mtl importer we instead embed material
// directives directly as fallback is file-based. Simpler and robust: feed a
// single .obj buffer that contains material-ish bytes so parseFile exercises
// the obj-side sibling readers (getVector3/getFloatValue analogues) as well as
// the mtllib directive which routes into getMaterialLib.

static void runOne(const uint8_t *buf, size_t len, const char *hint) {
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf, len, aiProcessPreset_TargetRealtime_Quality, hint);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- ANCHOR: feed the raw fuzz bytes through the exact mapping the
    // reference harness uses, so the recorded PoC remains a valid seed and
    // still reaches ObjFileMtlImporter::getFloatValue via the mtllib path. ---
    // Hint nullptr == let assimp sniff; the PoC's "mtllib" content drives OBJ.
    runOne(data, size, nullptr);

    // --- EXPLORE #1: force the OBJ importer explicitly via hint "obj" so that
    // the .obj parseFile path (getVector3 / getFloatValue / getMaterialLib /
    // getMaterialDesc / getGroupName...) is reached even if content sniffing
    // would otherwise misclassify the mutated input. ---
    if (size > 0) {
        runOne(data, size, "obj");
    }

    // --- EXPLORE #2: build an .obj buffer whose material-ish directives are
    // deliberately truncated right after the directive letter, to probe the
    // sibling out-of-bounds reads in load()'s switch arms (Ns/Ni/d/Ka/Kd/Ks/
    // Ke/Tf/illum/map_*). We construct it from the fuzz bytes so mutations
    // still steer, then append crafted tail lines with no trailing newline. ---
    {
        std::string obj;
        // Use some fuzz bytes to seed the object/material names so coverage of
        // getObjectName/getGroupName/getMaterialDesc varies with mutation.
        size_t take = size < 16 ? size : 16;
        std::string seed(reinterpret_cast<const char *>(data), take);
        // Strip embedded newlines/NULs from seed to keep it on one token line.
        for (char &c : seed) {
            if (c == '\n' || c == '\r' || c == '\0') c = '_';
        }

        obj += "o ";
        obj += seed;
        obj += "\n";
        obj += "g ";
        obj += seed;
        obj += "\n";
        obj += "v 1 2 3\n";
        obj += "vn 0 0 1\n";
        obj += "vt 0 0\n";
        obj += "usemtl ";
        obj += seed;
        obj += "\n";
        obj += "f 1 1 1\n";
        // Material directives truncated at buffer end (no newline) — these are
        // the sibling shapes of the reported getFloatValue crash:
        //   "Ns" with nothing after -> ++m_DataIt lands on 's', then
        //   getFloatValue -> CopyNextWord/fast_atof past end.
        // Pick which trailing directive via a fuzz byte for variety.
        uint8_t sel = size > 0 ? data[size - 1] : 0;
        const char *tails[] = {
            "Ns",      // specular exponent, truncated
            "Ni",      // index of refraction, truncated
            "d",       // alpha, truncated
            "Ka",      // ambient color, truncated
            "Kd",      // diffuse color, truncated
            "Ks",      // specular color, truncated
            "Ke",      // emissive color, truncated
            "Tf",      // transmission color, truncated
            "illum",   // illumination model, truncated
            "map_Kd",  // texture, truncated
            "d",       // alpha value directive again as 'd' default branch
        };
        const size_t ntails = sizeof(tails) / sizeof(tails[0]);
        obj += tails[sel % ntails];
        // NOTE: intentionally no trailing newline and no trailing value.

        runOne(reinterpret_cast<const uint8_t *>(obj.data()), obj.size(), "obj");

        // --- ORACLE / METAMORPHIC: idempotence of parsing the SAME well-formed
        // buffer twice must not change observable crash-freedom; more usefully,
        // parsing a buffer with a well-terminated material value vs. the exact
        // same buffer with a trailing newline appended must behave consistently
        // (both succeed-or-both-fail-without-crash). A fix that merely clamps
        // getFloatValue at EOF should make BOTH well-defined. ---
        std::string objTerminated = obj;
        objTerminated += " 0.5\n"; // give the dangling directive a real value
        runOne(reinterpret_cast<const uint8_t *>(objTerminated.data()),
               objTerminated.size(), "obj");
    }

    // --- EXPLORE #3: re-entrant / repeated use — run the raw PoC a second
    // time to surface any cross-import state that was not reset (the GetModel /
    // material list persistence siblings). ---
    if (size > 0) {
        runOne(data, size, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}