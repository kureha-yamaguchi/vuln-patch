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

// H1: drive execution into Assimp::ObjFileMtlImporter::getColorRGBA
//
// Route: build a .obj that contains a 'mtllib' directive. The referenced
// material file cannot be opened from the in-memory IO system, so the OBJ
// parser falls back to opening "<objname>.mtl" via the SAME MemoryIOSystem.
// We therefore register the material content as the fallback file by naming
// the main .obj buffer so the fallback name resolves to our injected bytes.
//
// Since ReadFileFromMemory only exposes ONE in-memory file, we instead craft
// the .obj itself so that the SAME buffer, re-read as .mtl via the fallback
// path, carries a 'Ka'/'Kd'/'Ks'/'Ke'/'Tf' color directive that ends right
// at (or past) the end of the buffer — making getColorRGBA -> getFloatValue
// read beyond m_DataItEnd.
//
// We keep the reference harness's bytes->API mapping (pass (data,size)
// straight to ReadFileFromMemory with the "obj" hint) so the recorded PoC
// remains a valid seed, but we APPEND a color directive tail carved/derived
// from the fuzz bytes so mutations steer which color directive is exercised
// and whether it terminates the buffer.
//
// To ensure the fallback .mtl path is actually taken with content we control,
// we construct a combined buffer: the fuzzer data (anchor) followed by a
// synthesized .obj body that forces a mtllib load whose fallback file is the
// same MemoryIOSystem magic file. In practice the simplest reliable way to
// reach getColorRGBA is to make the whole in-memory file BE both the .obj and
// (via fallback) the .mtl, with a trailing unterminated color directive.

static const char *kColorDirectives[] = {
    "\nKa", "\nKd", "\nKs", "\nKe", "\nTf",
    "\nKa ", "\nKd 1", "\nKs 0.5", "\nTf 1 1",
    "\nnewmtl m\nKd",
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // --- Pass 1: anchor. Feed (data,size) verbatim as an .obj, exactly like
    // the reference harness's byte mapping. This keeps the recorded PoC valid
    // as a seed and exercises the mtllib fallback load path.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    }

    // --- Pass 2: explore H1 (getColorRGBA). Build an .obj whose content, when
    // re-read as the fallback .mtl, ends in a color directive with no trailing
    // value, so getColorRGBA -> getFloatValue walks past m_DataItEnd.
    //
    // The fallback material name is derived from the model filename, and the
    // MemoryIOSystem resolves it back to the same in-memory buffer. So the
    // same bytes are parsed both as .obj (seeing 'mtllib') and as .mtl
    // (seeing the color directive). We construct a buffer that is valid for
    // both roles.
    {
        // Carve a selector byte from the fuzz input to vary the color
        // directive; give libFuzzer the full range (no clamping of intent).
        unsigned char sel = (size > 0) ? data[0] : 0;
        const size_t n = sizeof(kColorDirectives) / sizeof(kColorDirectives[0]);
        const char *tail = kColorDirectives[sel % n];

        // Build an .obj body that triggers material-library loading, then
        // append the color-directive tail so the SAME buffer, parsed as the
        // fallback .mtl, ends on a bare color token.
        std::string obj;
        obj += "mtllib $$$___missing___$$$\n"; // forces fallback .mtl open
        obj += "v 0 0 0\n";

        // Append arbitrary fuzz-derived bytes between the obj part and the
        // color directive so mutations can reshape intermediate state.
        if (size > 1) {
            size_t take = size - 1;
            if (take > 256) take = 256;
            // Keep it on comment-ish lines so the OBJ parser skips them but
            // the MTL re-parse still scans the trailing color directive.
            obj += "# ";
            obj.append(reinterpret_cast<const char *>(data + 1), take);
            obj += "\n";
        }

        // The crucial part: end the buffer immediately after the color token.
        obj += tail; // e.g. "\nKd" with NO trailing newline/value

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    }

    // --- Pass 3: a pure-.mtl style buffer fed with the "mtl" hint is not a
    // separate importer entry here; instead vary the directive letter directly
    // using remaining fuzz bytes to reach the K/T switch arms distinctly.
    {
        // Carve two control bytes.
        unsigned char letter = (size > 2) ? data[2] : 'K';
        unsigned char sub    = (size > 3) ? data[3] : 'd';

        std::string obj;
        obj += "mtllib $$$___nope___$$$\n";
        obj += "newmtl material\n";

        // Build a one-char + one-char directive that ends the buffer so the
        // ++m_DataIt after matching 'K'/'T' dereferences past end, and the
        // subsequent getColorRGBA reads OOB.
        std::string line = "\n";
        line += static_cast<char>(letter); // 'K','k','T','N','n','d'...
        line += static_cast<char>(sub);    // 'a','d','s','e','f','i'...
        // No trailing value, no newline — ends exactly on the token.
        obj += line;

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}