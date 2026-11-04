#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// Public assimp headers (kept verbatim and first, matching reference harness)
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Reach the C public entry point aiImportFileFromMemoryWithProperties, a
// different route into the region than Importer::ReadFileFromMemory used by
// the reference harness.
#include <assimp/importerdesc.h>
#include <assimp/config.h>

using namespace Assimp;

// H5: Drive ObjFileMtlImporter::getTexture() through a NULL current material.
//
// Route construction:
//   - We build an OBJ in memory whose first material-library reference points
//     at the MemoryIOSystem magic filename, so the OBJ buffer is re-opened as
//     its own MTL (same self-reference trick as the PoC).
//   - The MTL portion (same buffer) begins with a texture keyword
//     (map_Kd / bump / refl / disp) BEFORE any 'newmtl' line, so
//     m_pModel->m_pCurrentMaterial is still null when getTexture() dereferences
//     it. The fuzzer owns the specific keyword and the texture token.
//   - We enter through aiImportFileFromMemoryWithProperties (a public C API
//     NOT used by the accepted harnesses), with a property store, to open a
//     distinct route into the same region.
//
// The whole container is emitted in-harness; fuzz bytes are spliced into the
// fields that matter so libFuzzer starts already inside the OBJ/MTL dialect.

static const char *MAGIC = "$$$___magic___$$$";

// The four texture-triggering keyword prefixes that reach getTexture() in
// load() before any newmtl (case 'm'/'b'/'r' and the 'disp' branch of 'd').
static const char *kKeywords[] = {
    "map_Kd",
    "map_Ka",
    "map_Ks",
    "map_bump",
    "bump",
    "refl",
    "disp",
};
static const size_t kNumKeywords = sizeof(kKeywords) / sizeof(kKeywords[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve a keyword selector from the first byte, give libFuzzer the full
    // range (modulo over all keyword choices).
    const uint8_t sel = data[0];
    const char *keyword = kKeywords[sel % kNumKeywords];

    // Remaining bytes become the texture token / trailing material payload.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the in-memory OBJ/MTL container.
    //
    // Layout (as a single buffer, since the OBJ 'mtllib <magic>' re-opens this
    // same buffer as the MTL file):
    //
    //   <keyword> <payload...>\n     <- parsed as MTL statement first (no newmtl
    //                                    yet => m_pCurrentMaterial == null =>
    //                                    getTexture() dereferences null)
    //   mtllib $$$___magic___$$$\n   <- OBJ directive re-opening this buffer
    //
    // Note: the MTL importer parses the WHOLE buffer, so whichever relevant
    // keyword line comes first with no preceding 'newmtl' is what triggers the
    // null deref. We place the texture keyword first.
    std::string buf;
    buf.reserve(payloadLen + 64);

    // Leading texture keyword line BEFORE any newmtl.
    buf.append(keyword);
    buf.push_back(' ');
    // Splice the fuzzer-owned token bytes verbatim (do not re-encode), but keep
    // newlines from prematurely terminating the keyword line in a way we don't
    // intend; we simply append raw and let mutations explore.
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);
    buf.push_back('\n');

    // The OBJ directive that makes the MemoryIOSystem hand this very buffer back
    // as the material library.
    buf.append("mtllib ");
    buf.append(MAGIC);
    buf.push_back('\n');

    // Ensure the OBJ is above ObjMinSize and parseable.
    buf.append("o x\n");

    // Enter through a public C API distinct from the reference harness route.
    // pHint "obj" forces the OBJ importer selection and shapes the fallback
    // ".mtl" name.
    aiPropertyStore *props = aiCreatePropertyStore();

    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        buf.data(),
        static_cast<unsigned int>(buf.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (sc) {
        aiReleaseImport(sc);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}