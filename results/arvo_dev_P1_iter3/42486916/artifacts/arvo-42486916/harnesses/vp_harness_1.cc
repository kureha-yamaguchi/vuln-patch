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

// H2: Assimp::ObjFileMtlImporter::load, case 'd' displacement check.
//
// Root cause: inside load(), case 'd' dereferences *(m_DataIt+1),
// *(m_DataIt+2), *(m_DataIt+3) to test for the "disp" prefix WITHOUT
// checking those offsets against m_DataItEnd. A material line beginning
// with 'd' that ends within 3 bytes of the buffer end lets those reads
// walk past the end of the MTL buffer.
//
// Route: the public Importer::ReadFileFromMemory, same as the reference
// harness and the recorded PoC. We feed an .obj that contains a 'mtllib'
// directive (which triggers material-file loading via the MemoryIOSystem),
// and we shape the referenced .mtl buffer so its body is a 'd'-prefixed
// token sitting right at the end of the buffer — exercising the unchecked
// *(m_DataIt+1..3) reads in the 'd' branch.
//
// We keep the PoC byte-to-API mapping for the main input (data,size passed
// straight to ReadFileFromMemory), but bias construction of an .obj/.mtl
// pair so mutations explore the 'd' displacement sub-path rather than only
// re-finding the alpha-value getFloatValue site.

// The MemoryIOSystem only serves the single in-memory file; the 'mtllib'
// referenced file cannot be opened, so getMaterialLib() falls back to a
// file named "<modelname minus 3 chars>mtl". AI_MEMORYIO_MAGIC_FILENAME
// gives us the model name; we cannot easily inject a second file through
// this API. Therefore the most reliable deep route is to let the fuzzer
// drive the raw (data,size) exactly like the reference harness (preserving
// the PoC as a valid seed), AND additionally attempt a synthesized .obj
// whose bytes carry a 'd'-directive-heavy tail so the parser/mtl loader
// path is pushed toward the 'd' branch when a material buffer is reached.

static void run_once(const uint8_t *buf, size_t len, const char *hint) {
    if (!buf || !len) return;
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf, len, aiProcessPreset_TargetRealtime_Quality, hint);
    (void)sc;

    aiDetachLogStream(&stream);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // 1) ANCHOR: drive the raw fuzz bytes straight into the API exactly as
    //    the reference harness does. This keeps the recorded PoC valid as a
    //    seed and lets mutations explore naturally.
    run_once(data, size, nullptr);

    // 2) EXPLORE (H2): synthesize an .mtl-style payload that is biased
    //    toward the 'd' displacement check sub-path. The .obj importer will
    //    try to interpret the buffer; when a material buffer is handed to
    //    ObjFileMtlImporter::load(), a 'd'-prefixed token at the very end of
    //    the buffer exercises the unchecked *(m_DataIt+1..3) reads.
    //
    //    We build a buffer that:
    //      - starts with fuzz-controlled bytes (so the fuzzer can steer which
    //        directives/newlines appear), and
    //      - ends with a bare 'd' directive with NO trailing bytes.
    //
    //    We pass hint "mtl" so assimp selects the MTL importer directly for
    //    this in-memory buffer, reaching load() without needing a second
    //    external file.
    {
        // Carve a length for the leading fuzz-controlled region.
        size_t carve = size;
        if (carve > 4096) carve = 4096;

        std::vector<char> mtl;
        mtl.reserve(carve + 8);

        // Prepend a material declaration so m_pCurrentMaterial is non-null
        // before the 'd' branch is taken (createMaterial via 'newmtl').
        static const char decl[] = "newmtl m\n";
        mtl.insert(mtl.end(), decl, decl + (sizeof(decl) - 1));

        // Append fuzz-controlled body. Let the fuzzer provide directive bytes
        // and newlines; do NOT sanitize.
        mtl.insert(mtl.end(), data, data + carve);

        // Choose a tail directive from the first fuzz byte so the fuzzer can
        // vary which end-of-buffer directive is probed, but bias toward 'd'
        // (the assigned sibling site). No trailing newline / no trailing
        // bytes after the directive letter(s).
        uint8_t sel = data[0];
        switch (sel & 0x3) {
            case 0: mtl.push_back('\n'); mtl.push_back('d'); break;          // bare 'd' at end
            case 1: mtl.push_back('\n'); mtl.push_back('d'); mtl.push_back('i'); break; // 'di' at end
            case 2: mtl.push_back('\n'); mtl.push_back('d'); mtl.push_back('i'); mtl.push_back('s'); break; // 'dis'
            default: mtl.push_back('\n'); mtl.push_back('d'); mtl.push_back('i'); mtl.push_back('s'); mtl.push_back('p'); break; // 'disp'
        }

        run_once(reinterpret_cast<const uint8_t *>(mtl.data()), mtl.size(), "mtl");
    }

    // 3) EXPLORE: also route through the .obj path with an embedded mtllib
    //    directive at buffer end, so the top-level parser's 'm'/mtllib
    //    handling is exercised with a truncated trailing directive.
    {
        size_t carve = size;
        if (carve > 2048) carve = 2048;

        std::vector<char> obj;
        obj.reserve(carve + 32);
        obj.insert(obj.end(), data, data + carve);

        // Append a 'd'-terminated line so if these bytes are treated as a
        // material body the 'd' branch is reached at the very end.
        static const char tail[] = "\nd";
        obj.insert(obj.end(), tail, tail + (sizeof(tail) - 1));

        run_once(reinterpret_cast<const uint8_t *>(obj.data()), obj.size(), "obj");
    }

    return 0;
}