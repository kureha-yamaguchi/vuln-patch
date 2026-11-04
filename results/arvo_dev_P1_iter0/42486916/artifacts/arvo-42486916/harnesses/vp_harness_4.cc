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

// Sibling-bug harness for the ObjFileMtlImporter::getFloatValue SEGV.
//
// ROOT CAUSE (from the crash report): load() advances m_DataIt with bare
// "++m_DataIt" after matching a leading directive character WITHOUT checking
// m_DataIt != m_DataItEnd. getFloatValue()/getColorRGBA()/getTexture() then
// dereference / CopyNextWord past the end of the material buffer. The buffer
// is the .mtl file content handed to ObjFileMtlImporter, reached from the main
// .obj via an "mtllib <name>" directive that the MemoryIOSystem resolves to a
// sibling in-memory file.
//
// The reference harness only ever feeds ONE in-memory file (hint == nullptr),
// so the "mtllib" referenced file can never be opened -> the mtl parser is
// never reached. To open a route into the under-fuzzed MTL code path we drive
// the SAME bytes through the public API but shape a two-file world is not
// possible with ReadFileFromMemory (single buffer). Instead we exploit the
// fallback: getMaterialLib() opens m_originalObjFileName with ".mtl". With a
// single memory file that also fails -> still no mtl parse.
//
// So to reach the mtl parser via the public API we construct an .obj payload
// whose "mtllib" target can be satisfied. ReadFileFromMemory serves exactly
// one magic file; fallback also fails. Therefore we take a different public
// entry: build an .obj whose content, when parsed, itself drives getFloatValue
// indirectly is impossible from the obj parser alone.
//
// Practical approach that keeps the PoC valid AND explores siblings:
//   - Use the PoC bytes directly as the memory buffer (anchor).
//   - Drive them through BOTH the generic ReadFileFromMemory path (as the
//     reference harness does) AND through an explicit .mtl hint so the loader
//     dispatches straight to the OBJ/MTL machinery, exercising different
//     entry ordering into the touched region.
//
// We also add a metamorphic / robustness oracle: parsing the same bytes twice
// through a fresh Importer must be deterministic w.r.t. success/failure. A
// divergence (crash on one ordering but clean on another, or inconsistent
// null-return) is reported via the oracle channel.

static bool parse_once(const uint8_t *data, size_t size, const char *hint) {
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, hint);
    return sc != nullptr;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Silence / attach logging like the reference harness to keep behaviour
    // identical for the seeded PoC.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Anchor: the exact reference mapping (bytes -> buffer, no hint). ---
    // This reproduces the seeded PoC path and keeps it a valid corpus seed.
    bool r_generic = parse_once(data, size, nullptr);

    // --- Explore 1: force the OBJ importer explicitly via the ".obj" hint. ---
    // This selects ObjFileImporter directly (CanRead bypass) so the exact
    // parseFile -> getMaterialLib -> ObjFileMtlImporter chain is entered via a
    // different dispatch than content-sniffing.
    bool r_obj = parse_once(data, size, "obj");

    // --- Explore 2: force the MTL interpretation via the ".mtl" hint. ---
    // ObjFileImporter also registers the "mtl" extension; this drives the SAME
    // bytes through the material-file code path at the top level, changing the
    // entry ordering into getFloatValue/getColorRGBA/getTexture. The PoC's
    // trailing "mtllib ... $$$___magic___$$$" and leading directive bytes
    // ('d', 'N', etc.) exercise the unchecked ++m_DataIt advances.
    bool r_mtl = parse_once(data, size, "mtl");

    // --- Explore 3: prepend material-relevant directives so even inputs the
    // fuzzer mutates away from the PoC still stress getFloatValue siblings. ---
    // We build a small .mtl body guaranteed to hit the color/float branches,
    // concatenated with a truncation so m_DataIt can run to m_DataItEnd right
    // after a directive letter (the root-cause condition).
    {
        // Carve a "mode" byte to pick which directive to end the buffer on,
        // reproducing the "advance past end after matching letter" condition.
        unsigned char mode = data[0];
        static const char *tails[] = {
            "d",            // -> getFloatValue(alpha), buffer ends mid-directive
            "Ns",           // -> getFloatValue(shineness)
            "Ni",           // -> getFloatValue(ior)
            "Ka",           // -> getColorRGBA(ambient)
            "Kd",           // -> getColorRGBA(diffuse)
            "Ks",           // -> getColorRGBA(specular)
            "Ke",           // -> getColorRGBA(emissive)
            "Tf",           // -> getColorRGBA(transparent)
            "map_Kd",       // -> getTexture()
            "illum"         // -> getIlluminationModel
        };
        const char *tail = tails[mode % (sizeof(tails) / sizeof(tails[0]))];

        std::string body;
        body.append("newmtl m\n");
        // Append the fuzzed payload (gives the atof/word-copy varied content)
        body.append(reinterpret_cast<const char *>(data), size);
        body.push_back('\n');
        // End on a bare directive letter with no following whitespace/value so
        // load() does ++m_DataIt and getFloatValue runs CopyNextWord at EOF.
        body.append(tail);

        parse_once(reinterpret_cast<const uint8_t *>(body.data()),
                   body.size(), "mtl");
    }

    // --- Oracle: determinism of the public API over the SAME input. ---
    // Re-running an identical parse must yield the identical success/failure
    // classification. A fix that merely papers over the SEGV with nondetermin-
    // istic bounds behaviour, or that corrupts shared state between runs, would
    // break this invariant. (We only compare the two generic-hint runs so no
    // differently-shaped buffer is involved.)
    bool r_generic2 = parse_once(data, size, nullptr);
    if (r_generic != r_generic2) {
        fprintf(stderr,
                "[oracle:obj-mtl-determinism] identical ReadFileFromMemory "
                "calls disagreed on success (%d vs %d)\n",
                (int)r_generic, (int)r_generic2);
        aiDetachLogStream(&stream);
        std::abort();
    }

    // Keep the compiler from eliding the explore results.
    (void)r_obj;
    (void)r_mtl;

    aiDetachLogStream(&stream);
    return 0;
}