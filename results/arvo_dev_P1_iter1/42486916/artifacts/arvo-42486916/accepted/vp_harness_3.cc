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

// Reach deeper into the OBJ/MTL parser machinery through public headers.
#include <assimp/fast_atof.h>

using namespace Assimp;

// ---------------------------------------------------------------------------
// Root cause under analysis:
//   ObjFileMtlImporter::getFloatValue() blindly advances m_DataIt via
//   CopyNextWord and dereferences without re-checking against m_DataItEnd.
//   load() similarly does `++m_DataIt; if (*m_DataIt == ...)` after a single
//   token character, with no bounds guard — an MTL buffer that ends right
//   after 'd', 'N', 'n', 'K', 'T' etc. walks m_DataIt past the end.
//
// The sibling-finding strategy:
//   (1) BEFORE anchoring the known crash path, exercise a different public
//       decimal-parsing entry point (fast_atof) that the crash frame itself
//       calls — fast_atof(&m_buffer[0]). We feed it the SAME fuzz bytes as a
//       NUL-terminated string and cross-check an invariant that must hold for
//       ANY correct floating-point parser: parsing the textual form of the
//       value it produced must reproduce that same value (idempotent
//       round-trip on canonical finite output). A disagreement that is not a
//       NaN/inf artifact indicates a parser defect reachable from the same
//       region. This adds evidence a sanitizer never collects.
//   (2) THEN anchor: drive the identical (data,size) bytes through the real
//       ReadFileFromMemory path with a ".obj"/no-hint so the OBJ importer,
//       getMaterialLib(), ObjFileMtlImporter and getFloatValue are all
//       reached exactly as in the original PoC.
// ---------------------------------------------------------------------------

static bool finite_float(float f) {
    // avoid <cmath> name clashes; manual finite test
    return (f == f) && (f - f == 0.0f);
}

static void metamorphic_atof_check(const uint8_t *data, size_t size) {
    // Carve a NUL-terminated token from the payload.
    size_t n = size;
    if (n > 128) n = 128;
    char *buf = (char *)malloc(n + 1);
    if (!buf) return;
    memcpy(buf, data, n);
    buf[n] = '\0';

    // First parse: exactly what getFloatValue() does downstream.
    ai_real v1 = (ai_real)fast_atof(buf);

    free(buf);

    float f1 = (float)v1;
    if (!finite_float(f1)) {
        // Non-finite: parser may legitimately clamp/produce inf; don't assert.
        return;
    }

    // Re-render the parsed value in a canonical textual form and re-parse it.
    // Any correct decimal parser must map the canonical print of its own
    // finite output back to (approximately) the same value.
    char rendered[64];
    snprintf(rendered, sizeof(rendered), "%.9g", (double)f1);

    ai_real v2 = (ai_real)fast_atof(rendered);
    float f2 = (float)v2;

    if (!finite_float(f2)) {
        return;
    }

    // Compare with a tolerance that accommodates float<->decimal rounding.
    float a = f1 < 0 ? -f1 : f1;
    float b = f2 < 0 ? -f2 : f2;
    float scale = a > b ? a : b;
    float diff = f1 - f2;
    if (diff < 0) diff = -diff;

    float tol = 1e-4f * (scale > 1.0f ? scale : 1.0f);
    if (diff > tol) {
        fprintf(stderr,
                "[oracle:fast_atof_roundtrip] fast_atof not idempotent on its "
                "own canonical output: first=%.9g rendered='%s' second=%.9g "
                "diff=%.9g tol=%.9g\n",
                (double)f1, rendered, (double)f2, (double)diff, (double)tol);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Quiet, but keep the same logging setup the reference harness uses so
    // the parse path behaves identically.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // (1) EXPLORE BEFORE ANCHOR: metamorphic parser invariant on the shared
    //     decimal-parsing primitive used by the crashing frame.
    metamorphic_atof_check(data, size);

    // (2) ANCHOR: same bytes-to-API mapping as the reference harness, so the
    //     recorded PoC still flows straight into ObjFileParser::parseFile ->
    //     getMaterialLib -> ObjFileMtlImporter -> load -> getFloatValue.
    {
        Importer importer;
        // Pass an explicit ".obj" hint sometimes, and nullptr (reference
        // behaviour) otherwise, to diversify the entry path into the OBJ
        // importer while keeping the raw payload byte-identical.
        const char *hint = (size & 1) ? "obj" : nullptr;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, hint);
        (void)sc;
    }

    // (3) RE-ENTRANT use: a second importer with a different hint to drive the
    //     same parsed state through an alternate selection path.
    {
        Importer importer2;
        const aiScene *sc2 = importer2.ReadFileFromMemory(
            data, size, aiProcess_ValidateDataStructure, "mtl");
        (void)sc2;
    }

    aiDetachLogStream(&stream);
    return 0;
}