#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// Project headers (kept verbatim and first, matching the reference target)
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// aiImportFileFromMemoryWithProperties lives in the C import API.
#include <assimp/cimport.h>

using namespace Assimp;

// We build an OBJ in-memory that drives the ObjFileParser::getMaterialDesc
// path (usemtl before any material/mtllib definition), then face geometry
// that consumes m_pCurrentMaterial downstream. No 'mtllib' line, so the
// route diverges from the recorded PoC (which self-referenced the OBJ as an
// MTL). The fuzzer owns the material name and the face indices so it can
// drive m_pCurrentMaterial / material-index state into violating values.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few bytes to carve controlling fields.
    if (size < 4) {
        return 0;
    }

    // Carve a material-name length (controls the usemtl token the OBJ-side
    // material state machine resolves) and give libFuzzer the whole range.
    size_t nameLen = data[0];              // 0..255, intentionally unclamped in semantics
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;
    if (nameLen > payloadLen) {
        nameLen = payloadLen;              // keep in-bounds of our own buffer only
    }

    // Material name is raw fuzz bytes (may be empty, may contain spaces,
    // control chars, etc). getNameNoSpace / getMaterialDesc must cope.
    std::string matName(reinterpret_cast<const char *>(payload), nameLen);
    // Strip embedded newlines/NULs only enough to keep it on one OBJ line;
    // we deliberately leave other odd bytes so the parser's token handling
    // is exercised with hostile input.
    for (char &c : matName) {
        if (c == '\n' || c == '\r') {
            c = ' ';
        }
    }

    // The remainder of the fuzz input becomes extra raw OBJ lines, spliced
    // after the geometry so the fuzzer can mutate additional directives
    // (e.g. more usemtl/face/vertex lines) that further stress material
    // state. These are passed through verbatim.
    const uint8_t *rest = payload + nameLen;
    size_t restLen = payloadLen - nameLen;

    // Build the OBJ container around the fuzzed fields.
    std::string obj;
    obj.reserve(restLen + matName.size() + 128);

    // Minimal geometry: three vertices.
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";
    obj += "vn 0 0 1\n";
    obj += "vt 0 0\n";

    // usemtl BEFORE any mtllib/newmtl -> exercises getMaterialDesc with no
    // material library ever loaded. This is the H4 route into the OBJ-side
    // 'current material may be null/undefined' assumption.
    obj += "usemtl ";
    obj += matName;
    obj += "\n";

    // Face lines that reference the (possibly nonexistent) material state.
    obj += "f 1 2 3\n";
    obj += "f 1/1/1 2/1/1 3/1/1\n";

    // A second usemtl + face so repeated material switching is exercised.
    obj += "usemtl ";
    obj += matName;
    obj += "\n";
    obj += "f 3 2 1\n";

    // Splice the remaining fuzz bytes as additional raw OBJ content. This
    // lets mutation reach other directives (g/o/s/l/p and more usemtl/f),
    // all flowing through the same material-state code without a preceding
    // mtllib. Newlines in 'rest' are preserved so multi-line structures form.
    if (restLen > 0) {
        obj.append(reinterpret_cast<const char *>(rest), restLen);
        obj += "\n";
    }

    // NEW ROUTE: use the C import API entry point
    // aiImportFileFromMemoryWithProperties (not exercised by the accepted
    // harnesses, which use the C++ Importer::ReadFileFromMemory). The pHint
    // "obj" forces selection of the OBJ importer and shapes the fallback
    // '.mtl' name, driving the same region via a different public API.
    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    if (scene != nullptr) {
        aiReleaseImport(scene);
    }

    return 0;
}