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

// H2: Assimp::ObjFileMtlImporter::load — the 'k'/'K', 'T', 'N'/'n' cases do
// `++m_DataIt` then immediately dereference `*m_DataIt` to pick the sub-directive
// without any end check. If the directive char is the last byte of the MTL
// buffer, that dereference walks past m_DataItEnd before any helper is called.
//
// Route: ReadFileFromMemory with hint "obj"; an OBJ file whose 'mtllib'
// directive names an embedded MemoryIOSystem file; that MTL file ends in a
// lone 'K'/'T'/'N' (or a directive char + one byte and nothing else).
//
// The MTL buffer is resolved through assimp's own MemoryIOSystem, which only
// serves the single buffer passed to ReadFileFromMemory. So we cannot supply a
// *separate* MTL file through the public in-memory API. Instead we make the
// OBJ's own mtllib fall-back path resolve to the magic in-memory file name by
// pointing mtllib at it, and we place the MTL directive bytes directly inside
// the OBJ buffer — the fuzzer varies which directive letter is last and whether
// bytes follow it.
//
// The cleanest way to reach the MTL parser's load() with an attacker-shaped
// buffer here: the mtllib fallback in getMaterialLib() opens
// <objfilename-without-ext>mtl. Since assimp renames the in-memory file to
// AI_MEMORYIO_MAGIC_FILENAME.obj, the fallback requests the same magic stem
// with ".mtl" — which MemoryIOSystem resolves to the one buffer we gave it.
// Therefore the SAME buffer is re-read as the MTL file. So we build one buffer
// that is a valid OBJ with 'mtllib ...' AND, when re-read as MTL, ends on a
// controlled directive letter.
//
// Concretely: prefix a minimal OBJ that references a missing material lib so
// the fallback kicks in, then let the tail of the buffer be the MTL directive
// bytes the fuzzer controls. Because the whole buffer is handed to the MTL
// importer on fallback, its final byte is attacker-controlled.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static Importer *importer = new Importer();

    // Carve a single controlling byte: the trailing MTL directive letter.
    // Give the fuzzer the whole range; do NOT clamp to "safe" directive chars.
    // Default to 'K' (color branch) when no fuzz byte is available.
    unsigned char directive = 'K';
    const uint8_t *payload = data;
    size_t payload_len = size;
    if (size >= 1) {
        directive = data[0];
        payload = data + 1;
        payload_len = size - 1;
    }

    // Build an OBJ buffer. Its header forces a 'mtllib' lookup; the fallback
    // re-reads this very in-memory buffer as the MTL file (same magic stem,
    // ".mtl"), so the MTL parser operates over a buffer whose tail we control.
    //
    // We make the tail end exactly on the directive char (or the directive
    // char + fuzzer bytes) with NO guaranteed trailing newline, so that
    // load()'s `++m_DataIt; *m_DataIt` runs with m_DataIt possibly == end.
    std::vector<char> buf;
    const char *obj_head =
        "o x\n"
        "mtllib mtlref\n";
    buf.insert(buf.end(), obj_head, obj_head + std::strlen(obj_head));

    // Splice the fuzzer-controlled payload (variant material content) in the
    // middle so the fuzzer can grow/shape the MTL body, then append the single
    // controlled directive letter as the final byte with no newline after it.
    if (payload_len) {
        buf.insert(buf.end(), (const char *)payload,
                   (const char *)payload + payload_len);
        // Ensure the controlled directive begins a fresh line so load()'s
        // switch dispatches on it rather than skipLine swallowing it.
        buf.push_back('\n');
    }
    buf.push_back((char)directive);
    // Intentionally NO trailing newline / byte: the directive char is the last
    // byte of the buffer, so after `++m_DataIt` the iterator is at end.

    // Keep input small and fast.
    if (buf.size() > (1u << 16)) {
        return 0;
    }

    const aiScene *sc = importer->ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj");
    (void)sc;

    return 0;
}