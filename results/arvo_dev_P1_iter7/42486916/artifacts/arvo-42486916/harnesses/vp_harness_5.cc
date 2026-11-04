#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// Keep the project's own include block VERBATIM and FIRST.
#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Public C API entry point not used by the accepted harness set.
#include <assimp/importerdesc.h>

using namespace Assimp;

// H5: drive the OBJ parser's own material-state path (parseFile -> 'u'
// usemtl / 'f' face branches) with property-style and material-reference
// lines that appear BEFORE any valid newmtl/mtllib, exercising the
// "no current material" assumption on the OBJ side rather than the MTL
// importer side.  We build an OBJ container in the harness: fixed header
// lines that steer parseFile into getMaterialDesc / getFace, with the
// fuzz bytes spliced into the material-name and face-index fields.
//
// Route differs from the accepted set in two ways:
//   (1) entry point aiImportFileFromMemoryWithProperties (C API) instead of
//       the C++ Importer::ReadFileFromMemory the reference harness used,
//   (2) the OBJ bytes are synthesised so parseFile follows the usemtl/face
//       branches, not the self-referential mtllib branch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time, cheap global init is unnecessary here; Importer is per-call.

    // Carve a material-name token and a chunk of "face" payload from the
    // fuzz bytes.  Give the fuzzer the whole range of both fields.
    // Layout: [1 byte: name length N][N bytes: material name][rest: raw payload]
    if (size < 2) {
        return 0;
    }

    size_t nameLen = data[0];
    const uint8_t *p = data + 1;
    size_t remaining = size - 1;
    if (nameLen > remaining) {
        nameLen = remaining;
    }

    // Build the material name token (strip embedded newlines so it stays on
    // one logical OBJ line; everything else, including control bytes, stays).
    std::string matName;
    matName.reserve(nameLen);
    for (size_t i = 0; i < nameLen; ++i) {
        char c = (char)p[i];
        if (c == '\n' || c == '\r') c = '_';
        matName.push_back(c);
    }
    if (matName.empty()) {
        matName = "x";
    }

    const uint8_t *payload = p + nameLen;
    size_t payloadLen = remaining - nameLen;

    // Assemble an OBJ buffer in memory.  The key property for H5 is that a
    // material-referencing / property line appears before any newmtl.
    //
    //   usemtl <fuzzname>     -> getMaterialDesc(), no prior newmtl
    //   f <fuzz face bytes>   -> getFace() referencing an undefined material
    //
    // We deliberately do NOT define the material first, so the OBJ parser's
    // material state is exercised with an unknown/undefined current material.
    std::string obj;
    obj.reserve(payloadLen + matName.size() + 64);

    // A couple of vertices so getFace has something to index into.
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";
    obj += "v 0 0 1\n";

    // usemtl referencing a material that was never declared.
    obj += "usemtl ";
    obj += matName;
    obj += "\n";

    // Fuzz-controlled face / payload lines.  We prefix face lines with 'f '
    // so parseFile enters getFace, but feed the raw fuzz bytes as the face
    // body so the index tokens (and any trailing garbage) are fuzzer-owned.
    // Split the payload on newlines but re-prefix each non-empty line with
    // 'f ' so the OBJ-side face path is driven repeatedly.
    size_t lineStart = 0;
    for (size_t i = 0; i <= payloadLen; ++i) {
        bool atEnd = (i == payloadLen);
        if (atEnd || payload[i] == '\n') {
            size_t lineLen = i - lineStart;
            if (lineLen > 0) {
                obj += "f ";
                obj.append((const char *)(payload + lineStart), lineLen);
                obj += "\n";
            }
            lineStart = i + 1;
        }
    }

    // Also append a bare 'usemtl <name>' with no argument variants and a
    // second usemtl to exercise material lookup/switch with undefined names.
    obj += "usemtl\n";
    obj += "usemtl ";
    obj += matName;
    obj += "\n";

    // Drive through the C public API (aiImportFileFromMemoryWithProperties),
    // which is in the reachable region and not used by the accepted set.
    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        obj.data(),
        (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    if (scene) {
        aiReleaseImport(scene);
    }

    return 0;
}