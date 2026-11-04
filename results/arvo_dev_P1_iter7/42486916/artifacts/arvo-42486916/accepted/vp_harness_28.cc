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

// The memory-IO magic filename suffix that makes a referenced resource resolve
// back to the primary in-memory input buffer.
static const char *kMagic = "$$$___magic___$$$";

// Build a self-referential OBJ: a numeric MTL-style line (controlled by the
// fuzzer) BEFORE any newmtl/usemtl, followed by a 'mtllib' pointing at the
// memory magic name. When parsed, getMaterialLib re-opens the same buffer as an
// MTL file; load() hits the 'N' branch (Ns/Ni) and calls
// getFloatValue(m_pCurrentMaterial->shineness/ior) with m_pCurrentMaterial
// still nullptr.
static std::vector<char> buildH1Container(const uint8_t *data, size_t size) {
    std::vector<char> buf;

    // --- First line: an MTL float directive before any material is created. ---
    // Carve the directive selector and the numeric token from the fuzz bytes so
    // libReader walks the 'N' branch (Ns => shineness, Ni => ior), and let the
    // fuzzer own the numeric payload (no clamping to safe values).
    char sel = (size > 0) ? (char)(data[0] & 1) : 0; // 0 => Ns, 1 => Ni
    buf.push_back('N');
    buf.push_back(sel ? 'i' : 's');
    buf.push_back(' ');

    // Numeric token straight from the fuzz bytes (whatever they are).
    size_t ntoken = size > 1 ? (size - 1) : 0;
    if (ntoken > 16) ntoken = 16;
    if (ntoken == 0) {
        buf.push_back('6'); // ensure getFloatValue has something to chew on
    } else {
        for (size_t i = 0; i < ntoken; ++i) {
            buf.push_back((char)data[1 + i]);
        }
    }
    buf.push_back('\n');

    // --- mtllib line pointing at the memory magic (self reference). ---
    const char *mtllib = "mtllib ";
    for (const char *p = mtllib; *p; ++p) buf.push_back(*p);
    for (const char *p = kMagic; *p; ++p) buf.push_back(*p);
    buf.push_back('\n');

    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Library init / logging exactly like the reference harness.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---------------------------------------------------------------------
    // ANCHOR: feed the raw (data, size) through the public API the SAME way
    // the reference harness does, so the recorded PoC still reaches the
    // crashing site (getFloatValue through the self-referential MTL route).
    // Same buffer construction, same hint (nullptr), no length prefix, no
    // re-encoding.
    // ---------------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    nullptr);
    }

    // ---------------------------------------------------------------------
    // EXPLORE (H1): build an OBJ container whose first MTL-relevant line is a
    // float directive ('Ns'/'Ni') before any newmtl, driving getFloatValue
    // into a DIFFERENT float sink (shineness / ior) than the PoC's 'd alpha'.
    // Force the OBJ importer deterministically via the "obj" hint so this is a
    // distinct route into the region (hint-forced ReadFileFromMemory).
    // ---------------------------------------------------------------------
    {
        std::vector<char> container = buildH1Container(data, size);
        Importer importer2;
        importer2.ReadFileFromMemory(container.data(), container.size(),
                                     aiProcessPreset_TargetRealtime_Quality,
                                     "obj");
    }

    aiDetachLogStream(&stream);
    return 0;
}