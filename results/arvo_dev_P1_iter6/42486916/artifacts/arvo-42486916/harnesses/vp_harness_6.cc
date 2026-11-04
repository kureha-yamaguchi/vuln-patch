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

// Explore route H4: ObjFileParser::getMaterialDesc via 'usemtl <name>' before any
// material/newmtl exists, plus geometry (v / f) lines whose fields come from the
// fuzz bytes. We drive this through the C API aiImportFileFromMemoryWithProperties
// with an explicit "obj" hint so the OBJ importer is selected deterministically and
// the parser reaches the m_pCurrentMaterial-handling code the reported crash's
// assumption lives in. Then we anchor by replaying the raw (data,size) bytes through
// the Importer::ReadFileFromMemory mapping exactly as the reference harness does.

static void run_raw_anchor(const uint8_t *data, size_t size) {
    // Exact reference-harness byte-to-API mapping: raw buffer, no hint.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Importer importer;
    importer.ReadFileFromMemory(data, size,
        aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&stream);
}

static void run_obj_explore(const uint8_t *data, size_t size) {
    // Build an OBJ text container where the fuzzer owns the material name and the
    // face indices, while we emit the fixed keyword tokens that steer the OBJ
    // parser into getMaterialDesc / getFace with no prior material created.
    //
    // Layout of carved input:
    //   byte[0]       : length of the usemtl material-name field
    //   following     : material-name bytes (may contain spaces, digits, anything)
    //   remainder     : spliced into vertex / face numeric fields as raw text
    if (size < 1) return;

    size_t off = 0;
    uint8_t nameLen = data[off++];
    if (nameLen > size - off) nameLen = (uint8_t)(size - off);

    std::string matName((const char *)(data + off), (size_t)nameLen);
    off += nameLen;

    // Remaining bytes become free-form numeric payloads for v/f lines.
    const char *rest = (const char *)(data + off);
    size_t restLen = size - off;
    std::string payload(rest, restLen);

    // Replace embedded NULs so they don't prematurely terminate the text buffer
    // (the parser works on a std::vector<char>, but keep it clean/predictable).
    for (char &c : payload) {
        if (c == '\0') c = ' ';
    }
    for (char &c : matName) {
        if (c == '\0' || c == '\n' || c == '\r') c = ' ';
    }

    std::string obj;
    obj.reserve(restLen + matName.size() + 128);

    // usemtl BEFORE any newmtl / mtllib — the H4 assumption: current material
    // may be null when geometry references it. Fuzzer controls the name.
    obj += "usemtl ";
    obj += matName;
    obj += "\n";

    // Vertices: first field fixed, rest of coords carved from fuzz payload so the
    // number parser and vertex store see arbitrary values.
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";
    if (!payload.empty()) {
        obj += "v ";
        obj += payload;
        obj += "\n";
    }

    // A face referencing material-tied geometry; the index text is partly fuzzer
    // owned so out-of-range / malformed indices can be exercised downstream.
    obj += "f 1 2 3\n";
    if (!payload.empty()) {
        obj += "f ";
        obj += payload;
        obj += "\n";
    }

    // Also drive another usemtl switch after geometry, then more faces, to exercise
    // repeated material-state transitions without a defined material.
    obj += "usemtl ";
    obj += matName;
    obj += "\n";
    obj += "f 3 2 1\n";

    // Use the C entry point (not called by accepted harnesses) with explicit hint.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(),
        (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    // 1) New route first: drive the OBJ geometry / material-desc path (H4) with the
    //    fuzz bytes carved into the material name and numeric fields. This runs to
    //    completion on a fixed build, letting the fuzzer explore from here.
    run_obj_explore(data, size);

    // 2) Anchor: replay the raw bytes exactly as the reference harness does, so the
    //    recorded PoC still reaches the known crash site on the vulnerable build.
    run_raw_anchor(data, size);

    return 0;
}