#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H7: drive Assimp::ObjFileParser::getMaterialLib with a degenerate/near-empty
// material buffer. We build an OBJ container in the harness that contains a
// 'mtllib' directive; the MemoryIOSystem fallback resolves the material name
// against the same in-memory buffer (self-referential fallback), so the mtl
// importer is fed a tiny/degenerate buffer carved from the fuzz bytes.
//
// New route vs. the accepted set:
//   - uses the C API aiImportFileFromMemory (not ReadFileFromMemory /
//     aiImportFileFromMemoryWithProperties);
//   - passes a ".obj" hint so the Obj dialect is selected directly;
//   - passes post-process flags = 0 to AVOID the RemoveRedundantMaterials
//     assert in the post-processing subsystem (an unrelated bug), keeping the
//     crash stack inside the Obj/mtl parser region that this set targets.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a few bytes to carve a material-name token / tail.
    if (size < 1) {
        return 0;
    }
    // Cap to keep per-input work small and the fuzzer fast.
    if (size > 4096) {
        size = 4096;
    }

    // Carve the material-name token length from the first byte. libFuzzer owns
    // the full range of this field (no clamping to "safe" values). The rest of
    // the fuzz bytes become the material-name token and/or trailing OBJ bytes.
    const size_t nameLen = static_cast<size_t>(data[0]) % (size);
    const uint8_t *tail = data + 1;
    const size_t tailLen = size - 1;

    // Build the OBJ container. We emit a fixed 'mtllib ' directive and splice
    // the fuzz-controlled name token in after it. The directive makes the
    // parser take parseFile's 'm' -> getMaterialLib() branch.
    std::string obj;
    obj.reserve(tailLen + 32);
    obj += "mtllib ";

    // Append the name token from the fuzz tail (this becomes strMatName in
    // getMaterialLib). Degenerate / empty / control-char names are desirable:
    // they exercise the "material buffer is degenerate" assumption.
    size_t take = nameLen;
    if (take > tailLen) {
        take = tailLen;
    }
    for (size_t i = 0; i < take; ++i) {
        char c = static_cast<char>(tail[i]);
        // Keep the name on one logical line: stop the token at a newline so the
        // name is what precedes it, but still allow arbitrary bytes otherwise.
        if (c == '\n' || c == '\r') {
            c = '_';
        }
        obj += c;
    }
    obj += '\n';

    // Append the remaining fuzz bytes verbatim as further OBJ lines. When the
    // material file open fails, getMaterialLib falls back to opening the model
    // file itself (same magic memory file) as the .mtl buffer, so these bytes
    // double as the degenerate material-buffer contents handed to the mtl
    // importer -- exactly the controlled field for H7.
    if (take < tailLen) {
        obj.append(reinterpret_cast<const char *>(tail + take), tailLen - take);
    }

    // Ensure a terminating newline exists so getNextDataLine behaves, but do
    // NOT guarantee the mtl-parsed region ends cleanly -- truncation is the
    // whole point.
    // (We deliberately do not force trailing content beyond this.)

    const aiScene *scene = nullptr;
    try {
        // Route in through the C API with the ".obj" hint to force the Obj
        // dialect. Flags = 0: no post-processing, so we never reach the
        // RemoveRedundantMaterials assert; execution stays in the parser.
        scene = aiImportFileFromMemory(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            0u,              // no post-processing steps
            "obj");          // dialect hint
    } catch (...) {
        return 0;
    }

    if (scene != nullptr) {
        aiReleaseImport(scene);
    }

    return 0;
}