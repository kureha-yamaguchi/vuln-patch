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
#include <assimp/cfileio.h>

// AI_MEMORYIO_MAGIC_FILENAME lives in MemoryIOWrapper.h; reach it through the
// public import path by using the hint-less memory API which synthesises the
// magic name internally. We only need to make the OBJ reference its own buffer,
// so we emit the literal magic token that ReadFileFromMemory produces.
static const char *MAGIC = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least one byte to pick the trailing selector and a little payload.
    if (size < 1) {
        return 0;
    }

    // Carve a selector set from the fuzz bytes. The whole range is given to the
    // fuzzer: the final selector byte(s) may be anything, so mutations can land
    // on 'd', 'K', 'N', 'T', 'k', 'n', etc. to probe the ++/deref overrun.
    //
    // Container layout (an OBJ that points mtllib at its own in-memory buffer):
    //
    //   mtllib $$$___magic___$$$\n
    //   <fuzz payload, which is re-parsed as MTL when the self-reference opens
    //    the same backing buffer>
    //
    // The decisive part for H9 is that the MTL-parsed text must END on a lone
    // selector byte with NO following byte / newline, so load() does
    // ++m_DataIt; *m_DataIt beyond m_DataItEnd.

    std::string obj;
    obj.reserve(size + 64);

    // The 'mtllib' directive. ObjFileParser::getMaterialLib resolves this name
    // through MemoryIOSystem, which maps the magic token back to the same input
    // buffer, so the whole OBJ gets re-parsed as MTL.
    obj += "mtllib ";
    obj += MAGIC;
    obj += "\n";

    // Splice the fuzz payload in verbatim. Because this payload is part of the
    // same buffer that gets re-parsed as MTL, lines such as "d", "Ns", "Ka",
    // "Tf", "disp" appearing here before any newmtl drive load()'s unchecked
    // branches. We deliberately do NOT append a trailing newline so the buffer
    // can end exactly on a selector byte.
    obj.append(reinterpret_cast<const char *>(data), size);

    // Guarantee at least one MTL-relevant branch is hit at end-of-buffer: if the
    // raw payload did not already end in a selector, force a scaffold line that
    // ends in a lone selector byte chosen from the fuzz input. This keeps the
    // controlling field fuzzer-owned (last byte) while anchoring the overrun.
    //
    // We only add the scaffold when the payload does not already terminate on a
    // bare selector, to avoid masking natural mutations.
    char last = obj.empty() ? '\0' : obj.back();
    bool endsSelector =
        (last == 'd' || last == 'K' || last == 'k' ||
         last == 'N' || last == 'n' || last == 'T');
    if (!endsSelector) {
        // Pick the selector from a fuzz byte so the fuzzer still controls it.
        static const char sel[] = { 'd', 'K', 'N', 'T', 'k', 'n' };
        char c = sel[data[0] % (sizeof(sel))];
        // Newline then lone selector with no trailing byte: load() will
        // ++m_DataIt past the end and dereference.
        obj += '\n';
        obj += c;
    }

    // Build a property store to exercise the alternate public entry point
    // aiImportFileFromMemoryWithProperties (a route not taken by the base
    // harness, which uses the plain ReadFileFromMemory / ReadFile path).
    aiPropertyStore *props = aiCreatePropertyStore();

    // Use the hint-less C API so the import machinery synthesises the same magic
    // filename the OBJ references. pHint "obj" steers detection to the OBJ
    // importer directly.
    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        0u,          // no post-processing: keep per-input work small
        "obj",
        props);

    if (scene) {
        aiReleaseImport(scene);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}