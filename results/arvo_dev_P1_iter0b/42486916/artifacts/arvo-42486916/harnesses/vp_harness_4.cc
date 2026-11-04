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

// --------------------------------------------------------------------------
// Root-cause analysis.
//
// The reported SEGV is in ObjFileMtlImporter::getFloatValue, reached via
// getMaterialLib() -> ObjFileMtlImporter() -> load().
//
// load() dispatches on *m_DataIt and then does ++m_DataIt followed by
// *m_DataIt WITHOUT re-checking against m_DataItEnd. getFloatValue() in turn
// calls CopyNextWord / fast_atof over m_buffer with no bound re-validation.
//
// The underlying root cause: the .mtl parser advances its iterator past a
// recognised leading byte and then dereferences / scans further without
// confirming it stayed inside [begin,end). Any single-byte or truncated
// directive line ('d', 'N', 'n', 'K', 'T', ...) at the very tail of the .mtl
// buffer violates that assumption. The PoC uses an 'mtllib' directive whose
// material-file body terminates right after a numeric directive.
//
// SIBLING STRATEGY:
//   The anchor path requires reaching the .mtl loader. The MemoryIOSystem
//   that ReadFileFromMemory installs resolves the fallback .mtl filename
//   derived from the (magic) OBJ filename. To actually enter the .mtl loader
//   with attacker-controlled bytes we must feed the whole thing through the
//   SAME single in-memory buffer that the OBJ parser reads and that the
//   fallback-material logic re-opens. The reference harness maps (data,size)
//   straight into ReadFileFromMemory with a null hint; we keep that mapping
//   exactly so the recorded PoC remains a valid seed.
//
//   To EXPLORE different innermost frames (getColorRGBA, getTexture,
//   createMaterial, getIlluminationModel, getFloatValue via Ns/Ni/d) rather
//   than merely re-triggering the one known crash, we drive the SAME bytes
//   through multiple post-process flag combinations and both the C++ and C
//   entry points. Each pass re-runs the full OBJ+MTL parse; mutations of the
//   PoC steer which .mtl directive sits at the truncated tail, so distinct
//   inner frames get exercised.
// --------------------------------------------------------------------------

static void runOnce(const uint8_t *data, size_t size, unsigned int flags,
                    const char *hint) {
    Importer importer;
    // Keep the reference harness's bytes->API mapping: raw (data,size),
    // no length prefix, no re-encoding.
    const aiScene *sc = importer.ReadFileFromMemory(data, size, flags, hint);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Anchor: identical mapping to the reference harness (null hint), so the
    // recorded 45-byte PoC reproduces the mtllib -> .mtl loader path.
    runOnce(data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    // Explore 1: force the OBJ importer explicitly via a hint. This takes a
    // different filename-construction path inside ReadFileFromMemory, which
    // changes the fallback .mtl name derived in getMaterialLib(), exercising
    // the Open()/fallback branch differently.
    runOnce(data, size, aiProcess_ValidateDataStructure, "obj");

    // Explore 2: a minimal flag set removes post-processing so the parser's
    // raw output (and any boundary mis-handling in the .mtl directive
    // dispatch) is reached without intervening passes masking it.
    runOnce(data, size, 0u, "obj");

    // Explore 3: drive the C route-in entry point
    // aiImportFileFromMemoryWithProperties, a sibling public API that reaches
    // the same ObjFileParser/ObjFileMtlImporter region through a different
    // call chain than the C++ Importer method.
    {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcess_Triangulate, "obj", nullptr);
        if (sc) {
            aiReleaseImport(sc);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}