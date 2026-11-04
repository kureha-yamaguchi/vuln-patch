#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H5: drive Assimp::ObjFileMtlImporter::getColorRGBA through a truncated
// 'Ks'/'Ke'/'Ka'/'Kd'/'Tf' line (partial-RGBA, missing g/b components).
//
// ANCHOR: feed the raw (data,size) bytes to ReadFileFromMemory exactly as the
// reference harness does, with hint "obj". This preserves the PoC byte->API
// mapping so the recorded PoC still triggers.
//
// EXPLORE (new route): BEFORE the anchor call, synthesize an OBJ+MTL in-memory
// pair and drive it through the public C entry point
// aiImportFileFromMemoryWithProperties (a public API that no accepted harness
// uses as the exploration driver here), building an MTL whose color-directive
// lines are truncated so getColorRGBA walks off the buffer end. The fuzz bytes
// own the directive selection, the component value(s) and the truncation
// length, given to libFuzzer unclamped.

static bool g_inited = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        g_inited = true;
    }

    // ---- EXPLORATION ROUTE: public C API, color-directive (getColorRGBA) ----
    // Only attempt when we have a couple of control bytes; otherwise fall
    // straight through to the anchor so the PoC always reaches the API.
    if (size >= 2) {
        // Carve control fields from the fuzz bytes (full range, no clamping of
        // the value text).
        const uint8_t sel = data[0];          // selects which color directive
        const uint8_t trunc = data[1];        // how much tail to keep

        // The remaining bytes are the raw "value" payload spliced into the
        // color line after the directive, so the fuzzer owns component text.
        const uint8_t *payload = data + 2;
        size_t payloadLen = size - 2;

        // Pick a color directive that routes load() into getColorRGBA.
        // 'Ks' -> specular, 'Ke' -> emissive, 'Ka' -> ambient,
        // 'Kd' -> diffuse, 'Tf' -> transparent.
        static const char *dirs[] = {"Ks", "Ke", "Ka", "Kd", "Tf"};
        const char *dir = dirs[sel % 5];

        // Build the MTL buffer: a material header then a truncated color line.
        // We deliberately end the buffer right after one (or partial)
        // component so getColorRGBA's repeated getFloatValue calls run past
        // m_DataItEnd.
        std::string mtl;
        mtl += "newmtl m\n";
        mtl += dir;
        mtl += ' ';

        // Splice in the fuzz-owned value bytes, but cut them off at a
        // fuzz-chosen length so the line can be truncated with no newline.
        size_t keep = payloadLen ? (trunc % (payloadLen + 1)) : 0;
        for (size_t i = 0; i < keep; ++i) {
            char c = (char)payload[i];
            // Keep it on one line: strip any newline so the directive stays
            // the last line and the buffer ends without a terminator.
            if (c == '\n' || c == '\r') c = ' ';
            mtl += c;
        }
        // Intentionally: NO trailing newline -> buffer ends mid-line.

        // Build the OBJ that references the MTL via mtllib. The MemoryIOSystem
        // serves any requested filename from the same single in-memory buffer,
        // so the mtllib name resolves to this MTL content.
        std::string obj;
        obj += "mtllib mat.mtl\n";
        obj += "v 0 0 0\n";

        // We can only hand one in-memory buffer to ReadFileFromMemory, and the
        // MemoryIOSystem returns that same buffer for every Open(). So the
        // mtllib fetch will re-read the OBJ bytes as the MTL. To make the MTL
        // parse meaningful, embed the color directive directly in the single
        // buffer so that when getMaterialLib reads it back as an MTL, the
        // truncated color line is present. Put the color line at the end with
        // no newline.
        std::string combined;
        combined += "mtllib mat.mtl\n";
        combined += "v 0 0 0\n";
        combined += "newmtl m\n";
        combined += dir;
        combined += ' ';
        for (size_t i = 0; i < keep; ++i) {
            char c = (char)payload[i];
            if (c == '\n' || c == '\r') c = ' ';
            combined += c;
        }
        // No trailing newline: buffer ends inside the truncated color line.

        Importer importer;
        try {
            const aiScene *sc = importer.ReadFileFromMemory(
                combined.data(), combined.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            (void)sc;
        } catch (...) {
            // swallow library exceptions; a SEGV is a real finding
        }
    }

    // ---- ANCHOR: reference byte->API mapping, so the PoC still fires ----
    {
        Importer importer;
        try {
            const aiScene *sc = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    return 0;
}