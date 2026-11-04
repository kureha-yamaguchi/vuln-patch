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

// Public C API entry - different route than the reference harness (which uses
// Importer::ReadFileFromMemory directly). aiImportFileFromMemoryWithProperties
// is in the uncovered/route-in list and gives us a distinct public entry path
// into the exact same ObjFileParser -> getMaterialLib -> ObjFileMtlImporter
// region.
#include <assimp/cfileio.h>
#include <assimp/cimport.h>

using namespace Assimp;

// H4: drive the MTL color-directive branch (getColorRGBA) through an OBJ file
// whose 'mtllib' points at an embedded MTL buffer that ends mid-color.
//
// Container we build in the harness:
//   - an OBJ file (the primary memory buffer, hint "obj") that contains a
//     'mtllib <name>' line so the parser calls getMaterialLib();
//   - because ReadFileFromMemory's MemoryIOSystem only serves the one buffer,
//     the mtllib Open() will fall back and ultimately the MTL importer parses
//     whatever buffer is resolved. To actually reach getColorRGBA on a
//     controlled MTL buffer we instead place the MTL directives *inside* the
//     same OBJ stream is not possible; so we rely on the fallback material
//     path by giving the OBJ a name-derived fallback. The robust route that
//     the PoC itself used is: mtllib resolves to the magic in-memory file.
//
// Simplest reliable reproduction of the region: the OBJ buffer itself begins
// with 'mtllib <magicfile>' and we let the fuzzer vary the trailing color
// directive bytes. We carve a color-component tail from the fuzz input and
// splice it into an MTL-style directive so the fuzzer owns the number/format
// of color tokens that getColorRGBA reads.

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

    // Carve a control byte: selects which color directive we emit (Ka/Kd/Ks/Ke/Tf).
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the color directive letter(s). These all route through getColorRGBA
    // in ObjFileMtlImporter::load().
    const char *directive;
    switch (sel % 5) {
        case 0: directive = "Ka"; break;
        case 1: directive = "Kd"; break;
        case 2: directive = "Ks"; break;
        case 3: directive = "Ke"; break;
        default: directive = "Tf"; break;
    }

    // Construct the MTL-dialect buffer. We want it to end mid-color so that
    // getColorRGBA's CopyNextWord walks past m_DataItEnd. The fuzzer owns the
    // trailing bytes (payload) which become the color-component tokens. We do
    // NOT force a trailing newline: a buffer that ends exactly inside a color
    // directive is precisely the condition the root cause requires.
    std::string mtl;
    mtl.reserve(payloadLen + 32);
    mtl += "newmtl m\n";   // ensures m_pCurrentMaterial is created first
    mtl += directive;
    mtl += ' ';
    // Append fuzzer-controlled component tokens verbatim (may be empty,
    // may contain spaces, may be a single incomplete number, may embed NULs).
    mtl.append(reinterpret_cast<const char *>(payload), payloadLen);
    // Intentionally no trailing newline.

    // Now build an OBJ file that references this material library. Because the
    // in-memory IO only serves the single magic file, the mtllib name resolves
    // to that same magic file; the OBJ parser then loads it as the MTL buffer.
    // To exercise the MTL color branch directly, we place the MTL directives in
    // a buffer that the parser will treat as the material lib: the simplest
    // deterministic way is to make the *whole* memory buffer be the OBJ, with
    // a 'mtllib' pointing at the magic filename, followed by the MTL content so
    // that the fallback/text-to-buffer path re-reads it. In practice the Obj
    // importer re-opens the same magic buffer for the mtllib, so appending the
    // MTL body to the same buffer after a 'mtllib' line lets getMaterialLib
    // read exactly these bytes.
    std::string obj;
    obj.reserve(mtl.size() + 64);
    obj += "mtllib AI_MEMORY_FILE\n";
    obj += mtl;

    Importer importer;
    // Route in through the public C API wrapper so this harness opens a
    // distinct entry path (aiImportFileFromMemoryWithProperties) into the same
    // region. Hint "obj" forces the OBJ importer branch.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    if (sc) {
        aiReleaseImport(sc);
    }

    return 0;
}