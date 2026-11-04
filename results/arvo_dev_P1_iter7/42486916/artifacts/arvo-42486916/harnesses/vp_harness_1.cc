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

// H2: drive ObjFileMtlImporter::load() so that a color-branch
// (Ka/Kd/Ks/Ke/Tf) line is parsed before any 'newmtl'/'usemtl', with
// m_pCurrentMaterial still nullptr. The MTL buffer is the OBJ buffer
// itself, reached by a self-referential 'mtllib' pointing at the
// MemoryIOSystem magic filename.
//
// We build the OBJ container in the harness: first non-comment line is a
// color directive (selector byte + components carved from the fuzz bytes),
// then a self-referential mtllib directive that re-parses this same buffer
// as MTL. The fuzzer owns the selector byte and the numeric payload.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a couple of bytes to carve the selector and payload.
    if (size < 1) {
        return 0;
    }

    // Carve a selector that picks which color branch 'load' will take.
    // Color branches in load():
    //   'Ka','Kd','Ks','Ke'  -> getColorRGBA(&m_pCurrentMaterial->...)
    //   'Tf'                 -> getColorRGBA(&m_pCurrentMaterial->transparent)
    // The fuzzer owns this selection via data[0].
    static const char *kColorLines[] = {
        "Ka",
        "Kd",
        "Ks",
        "Ke",
        "Tf",
    };
    const size_t kNumSel = sizeof(kColorLines) / sizeof(kColorLines[0]);
    const char *sel = kColorLines[data[0] % kNumSel];

    // The remainder of the fuzz input is spliced in as the raw operand text
    // after the selector token. This lets the fuzzer drive the color
    // components (and any trailing structure) directly through getColorRGBA
    // / fast_atof. We do NOT clamp these to "safe" numeric values.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the OBJ/MTL buffer:
    //   <selector> <payload bytes>\n
    //   mtllib $$$___magic___$$$\n
    //
    // The magic filename is the one Importer::ReadFileFromMemory hands to
    // MemoryIOSystem; opening it yields this very buffer, so getMaterialLib
    // re-feeds it into ObjFileMtlImporter with m_pCurrentMaterial == nullptr.
    std::string buf;
    buf.reserve(payloadLen + 64);
    buf.append(sel);
    buf.push_back(' ');
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);
    buf.push_back('\n');
    // The magic filename constant; self-reference back into the same buffer.
    buf.append("mtllib $$$___magic___$$$\n");

    Importer importer;
    importer.ReadFileFromMemory(buf.data(), buf.size(),
                                aiProcessPreset_TargetRealtime_Quality,
                                "obj");

    return 0;
}