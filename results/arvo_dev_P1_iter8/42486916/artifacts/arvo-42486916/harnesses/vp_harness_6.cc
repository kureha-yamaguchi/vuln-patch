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

// H5: drive Assimp::ObjFileMtlImporter::getColorRGBA via a truncated
// partial-RGBA ('Ks'/'Ke'/'Ka'/'Kd') material line.
//
// Route: build an OBJ that references an mtllib, then provide the mtl file
// by splicing the fuzz-controlled bytes into a 'Ks ...'/'Ke ...' line that
// ends before all three color components are present. getColorRGBA calls
// getFloatValue three times on the unguarded iterator, so a truncated line
// walks off the end — the same root cause as the PoC's float branch, but
// through the color branch.
//
// Anchor: we still feed the raw (data,size) bytes straight through
// ReadFileFromMemory with a nullptr hint, exactly like the reference
// harness, in a first pass — that preserves the PoC's byte-to-API mapping.
// Then we EXPLORE by constructing an in-harness OBJ+MTL container driving
// the color branch.

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_init) {
        g_init = true;
    }

    // ---- Pass 1: anchor — feed PoC bytes exactly like the reference harness.
    try {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    } catch (...) {
        // swallow; keep exploring below
    }

    // ---- Pass 2: explore — H5 color branch via OBJ -> mtllib -> MTL.
    //
    // The OBJ references a material library whose filename is a fixed token.
    // Because MemoryIOSystem maps all relative opens to the single in-memory
    // buffer, referencing any mtllib ultimately re-parses the same buffer as
    // the mtl content. We therefore build ONE buffer that is valid enough to
    // be taken as an OBJ (its 'mtllib' line) while also carrying a truncated
    // color directive, letting the mtl parser walk the degenerate tail.
    //
    // Carve a directive selector and component bytes from the fuzz input so
    // the fuzzer owns truncation and the color-channel values.
    {
        // Select which color directive to emit.
        unsigned char selector = (size > 0) ? data[0] : 0;
        const char *dir;
        switch (selector & 0x3) {
            case 0: dir = "Ks"; break; // specular
            case 1: dir = "Ke"; break; // emissive
            case 2: dir = "Ka"; break; // ambient
            default: dir = "Kd"; break; // diffuse
        }

        // The payload bytes (after the selector) become the "value tail" of
        // the color line, possibly supplying 0..N components with no newline
        // and no terminator before buffer end.
        const uint8_t *payload = (size > 1) ? data + 1 : data;
        size_t payload_len = (size > 1) ? size - 1 : 0;

        std::string buf;
        buf.reserve(payload_len + 64);

        // OBJ header: a mtllib line makes the OBJ parser call getMaterialLib,
        // which re-opens the same in-memory buffer as the mtl file.
        buf += "mtllib x\n";
        // A material line in the (same) buffer: newmtl so a current material
        // exists when the color directive is parsed.
        buf += "newmtl m\n";
        // The truncated color directive. Emit the directive + a single space,
        // then splice the fuzz bytes directly. Deliberately NO trailing
        // newline, so the line can end at buffer end with a partial RGBA.
        buf += dir;
        buf += ' ';
        buf.append(reinterpret_cast<const char *>(payload), payload_len);

        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                buf.data(), buf.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    // ---- Pass 3: explore — isolate the mtl color branch more directly by
    // giving ONLY a material-style buffer with a truncated color line,
    // hinted as "mtl" so the mtl dialect is taken where available, else as
    // obj as a fallback.
    {
        unsigned char selector = (size > 0) ? data[size - 1] : 0;
        const char *dir;
        switch (selector & 0x3) {
            case 0: dir = "Ks"; break;
            case 1: dir = "Ke"; break;
            case 2: dir = "Ka"; break;
            default: dir = "Tf"; break; // transmission -> getColorRGBA too
        }

        std::string buf;
        buf.reserve(size + 64);
        buf += "mtllib y\n";
        buf += "newmtl n\n";
        buf += dir;
        // Trailing single char then raw bytes, no newline at the end.
        buf += ' ';
        buf.append(reinterpret_cast<const char *>(data), size);

        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                buf.data(), buf.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    return 0;
}