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

// Public C API entry point (route-in not used by prior harnesses in this mode)
#include <assimp/cexport.h>

using namespace Assimp;

// H3: drive execution into Assimp::ObjFileMtlImporter::getTexture via an OBJ
// 'mtllib' that resolves (through MemoryIOSystem) to an MTL buffer whose first
// line is a truncated texture directive ("map_Kd", "bump", "refl", "disp...").
//
// Root cause under test: the MTL parser peeks ahead (e.g. *(m_DataIt+1),
// *(m_DataIt+2), *(m_DataIt+3)) and reads words off the buffer tail without
// first checking m_DataIt != m_DataItEnd, so a buffer that ends exactly at (or
// just past) a matched directive walks beyond buffer.end().
//
// We build the OBJ+MTL container ourselves so the fuzzer starts inside the
// right dialect, and carve the texture-keyword prefix + truncation point from
// the fuzz bytes so libFuzzer owns the controlling fields.

static void runImport(const std::string &obj) {
    // Route A: C++ Importer::ReadFileFromMemory with hint "obj".
    Importer importer;
    importer.ReadFileFromMemory(obj.data(), obj.size(),
                                aiProcessPreset_TargetRealtime_Quality, "obj");
}

static void runImportC(const std::string &obj) {
    // Route B (new entry point for this set): the C API
    // aiImportFileFromMemoryWithProperties, which reaches
    // Importer::ReadFileFromMemory through a different public surface.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(), (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj", nullptr);
    if (sc) {
        aiReleaseImport(sc);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) {
        return 0;
    }

    // --- carve controlling fields ---
    // byte 0: selects which texture-directive keyword prefix to emit.
    // byte 1: truncation length into that keyword (0 = emit nothing after it).
    // remaining bytes: raw MTL tail spliced in (fuzzer-owned payload).
    const uint8_t sel = data[0];
    const uint8_t trunc = data[1];
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    // Candidate MTL texture directive keywords reached from load()'s
    // 'm' / 'b' / 'r' / 'd...disp' cases -> getTexture().
    static const char *kKeywords[] = {
        "map_Kd",   // 'm' case
        "map_Ka",
        "map_Ks",
        "map_d",
        "map_bump",
        "bump",     // 'b' case
        "refl",     // 'r' case
        "disp",     // 'd' + "isp" -> getTexture()
        "map_Ns",
        "decal",
        "map_Kn",
    };
    const size_t kNumKeywords = sizeof(kKeywords) / sizeof(kKeywords[0]);
    const char *kw = kKeywords[sel % kNumKeywords];

    // Build the MTL buffer tail: a (possibly truncated) directive keyword,
    // followed by raw fuzz bytes, with NO guaranteed trailing newline — so the
    // buffer can end exactly at/near the directive char, violating the
    // "a matched directive is always followed by more bytes" assumption.
    std::string mtl;
    size_t kwLen = std::strlen(kw);
    size_t emit = trunc % (kwLen + 1); // 0..kwLen inclusive -> truncation point
    // Give the directive the standard "newmtl" header sometimes so a material
    // exists (not strictly required: getMaterialLib allows empty).
    if (sel & 0x80) {
        mtl += "newmtl m";
        // deliberately no trailing newline half the time
        if (sel & 0x40) {
            mtl += '\n';
        }
    }
    mtl.append(kw, emit);
    // Splice the fuzzer payload directly after the (truncated) keyword.
    if (payloadLen > 0) {
        mtl.append(reinterpret_cast<const char *>(payload), payloadLen);
    }

    // The MemoryIOSystem resolves any requested filename relative to the
    // single in-memory buffer; assimp's MemoryIOSystem returns the same backing
    // buffer for any open, so the OBJ's 'mtllib <name>' load reads from the
    // same memory region. To make the MTL *content* reach ObjFileMtlImporter,
    // we place the MTL text where the OBJ parser will consume it: assimp's
    // in-memory loader maps all opens to the provided buffer. We therefore
    // construct a single OBJ document whose mtllib directive will cause the
    // material file load to re-read this same buffer. To maximise the chance
    // that the MTL parser sees our crafted tail, we append the MTL bytes after
    // the OBJ body — the material-lib open returns the full buffer and the MTL
    // parser scans it line-by-line, hitting our truncated directive.

    std::string obj;
    // OBJ must be >= ObjMinSize; include a vertex and the mtllib directive.
    obj += "v 0 0 0\n";
    obj += "mtllib m\n"; // triggers getMaterialLib() -> ObjFileMtlImporter
    // Separator so the MTL directive sits on its own line context.
    obj += "\n";
    obj += mtl;

    // Primary route (anchored): reach getTexture via mtllib MTL parse.
    runImport(obj);

    // Secondary route (new public entry point): same bytes, different surface.
    // Only run occasionally to keep executions fast.
    if (sel & 0x01) {
        runImportC(obj);
    }

    return 0;
}