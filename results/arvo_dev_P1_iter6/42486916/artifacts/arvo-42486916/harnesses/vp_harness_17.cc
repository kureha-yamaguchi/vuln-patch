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

// C API entry point - a route not used as primary by accepted harnesses.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

// The magic filename MemoryIOSystem uses so an OBJ can re-open itself as MTL.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
    }

    if (size < 2) {
        return 0;
    }

    // Carve a control byte: selects Ns vs Ni and some layout choices.
    // The fuzzer owns these fully (not clamped to "safe" values).
    const uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    // Choose the per-material keyword that drives getFloatValue through a
    // NULL m_pCurrentMaterial (H1): 'Ns' -> shineness, 'Ni' -> ior.
    const char *keyword = (ctrl & 1) ? "Ns" : "Ni";

    // Build an OBJ text buffer. The OBJ parser sees 'mtllib <magic>' and
    // re-opens the SAME buffer as the MTL file. That MTL buffer must have a
    // material-property keyword (Ns/Ni) as its first relevant line, with NO
    // 'newmtl' before it, so load() writes through a NULL material.
    //
    // Because the OBJ buffer IS the MTL buffer, both the OBJ 'mtllib' line and
    // the MTL 'Ns'/'Ni' line live in the same text. The OBJ parser skips lines
    // it doesn't understand, so 'Ns ...' is harmless OBJ; the MTL parser acts
    // on it. We must ensure no 'newmtl' precedes the Ns/Ni when the MTL parser
    // walks the buffer from the top.
    //
    // Layout:
    //   Ns <fuzzed number>\n      <- MTL first relevant line => NULL deref
    //   mtllib $$$___magic___$$$\n
    //   <raw fuzz payload spliced in to let mutations explore>
    std::string obj;

    // Optionally let the control byte put the keyword line right at a buffer
    // boundary to also probe the unchecked *(m_DataIt+1..) reads (H3-ish),
    // but keep Ns/Ni as the primary driver.
    if (ctrl & 2) {
        // Keyword with minimal token: stresses CopyNextWord near end-of-line.
        obj += keyword;
        obj += "\n";
    } else {
        obj += keyword;
        obj += " ";
    }

    // Splice the fuzz payload as the numeric token / trailing data. This gives
    // libFuzzer the whole range for the float token and surrounding bytes.
    obj.append(reinterpret_cast<const char *>(payload), payloadLen);
    obj += "\n";

    // The mtllib self-reference that makes the OBJ buffer be reused as MTL.
    obj += "mtllib ";
    obj += kMagic;
    obj += "\n";

    // Ensure the file is large enough to pass ObjMinSize and includes a newline
    // terminator so the stream buffer yields the keyword line cleanly.
    if (obj.size() < 16) {
        obj.append(16 - obj.size(), '\n');
    }

    // Drive through the C-level public API with an explicit ".obj" hint so the
    // OBJ importer is selected deterministically.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(),
        static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    if (sc) {
        aiReleaseImport(sc);
    }

    return 0;
}