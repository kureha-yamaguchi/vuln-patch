#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H8: Discreet3DSImporter::ParseObjectChunk
//
// Root cause (shared with the MD5 header scan): a text/stream scan trusts a
// terminator (NUL byte / line-end) that may be absent before end-of-data, so
// `while (stream->GetI1()) ++cnt;` over the OBJBLOCK / BIT_MAP name string
// walks past the end of the in-memory buffer when the name runs to EOF with
// no 0 byte.
//
// Route: ReadFileFromMemory(data, size, 0, "3ds") -> format sniff picks 3DS
//   -> Discreet3DSImporter::InternReadFile -> ParseMainChunk
//   -> ParseEditorChunk -> ParseObjectChunk (CHUNK_OBJBLOCK name scan).
//
// We build the 3DS container in the harness so the fuzzer starts inside the
// right dialect, and splice the fuzz bytes into the OBJBLOCK name field (the
// field that matters for the unbounded scan).  We also keep an anchor path
// that hands the raw PoC bytes to ReadFileFromMemory with the MD5 hint so the
// recorded PoC still drives the known MD5 header scan.
//
// We deliberately pass pFlags = 0 (no post-processing) to avoid unrelated
// post-process defects (RemoveRedundantMats assertion), and we force the
// importer via an explicit hint so format sniffing cannot wander into
// OpenDDL/OpenGEX or other formats.

namespace {

// 3DS chunk tags (little-endian uint16 on the wire).
enum : uint16_t {
    CHUNK_MAIN     = 0x4D4D,
    CHUNK_OBJMESH  = 0x3D3D, // editor / object mesh block
    CHUNK_OBJBLOCK = 0x4000, // named object block -> triggers name scan
};

inline void put_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
}
inline void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
    v.push_back((uint8_t)((x >> 16) & 0xFF));
    v.push_back((uint8_t)((x >> 24) & 0xFF));
}

// Build a minimal 3DS file whose OBJBLOCK name is the fuzz payload with NO
// trailing NUL byte, so the name scan reads to end of buffer.
std::vector<uint8_t> build_3ds_objblock_unterminated(const uint8_t *name,
                                                     size_t nameLen) {
    // Innermost OBJBLOCK chunk: header (6 bytes) + name bytes (no NUL).
    std::vector<uint8_t> obj;
    put_u16(obj, CHUNK_OBJBLOCK);
    // Declared size is honest for the header+name, but there is deliberately
    // no 0 terminator inside the name region: the GetI1() loop scans until it
    // sees a 0 byte, running past the end of the buffer.
    uint32_t objSize = 6u + (uint32_t)nameLen;
    put_u32(obj, objSize);
    obj.insert(obj.end(), name, name + nameLen);

    // OBJMESH (editor) chunk wraps the OBJBLOCK.
    std::vector<uint8_t> edit;
    put_u16(edit, CHUNK_OBJMESH);
    put_u32(edit, 6u + (uint32_t)obj.size());
    edit.insert(edit.end(), obj.begin(), obj.end());

    // MAIN chunk wraps everything.
    std::vector<uint8_t> main;
    put_u16(main, CHUNK_MAIN);
    put_u32(main, 6u + (uint32_t)edit.size());
    main.insert(main.end(), edit.begin(), edit.end());

    return main;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- Anchor: keep the recorded PoC's byte-to-API mapping. ---
    // The reference harness calls ReadFileFromMemory(data, size, <preset>,
    // nullptr).  We hand the raw bytes to the MD5 route with an explicit hint
    // so the recorded MD5Version PoC still drives MD5Parser::ParseHeader,
    // while pinning the importer so sniffing cannot wander off into unrelated
    // formats, and using pFlags = 0 to skip post-processing.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size, 0, "md5mesh");
    }

    // --- Explore: H8, the 3DS OBJBLOCK unbounded name scan. ---
    // Treat the fuzz bytes as the name payload for the OBJBLOCK chunk; the
    // fuzzer owns the full byte range of the name, including whether it ever
    // contains a 0 byte.
    {
        std::vector<uint8_t> file =
            build_3ds_objblock_unterminated(data, size);

        Importer importer;
        // Explicit "3ds" hint forces the Discreet3DS importer; pFlags = 0
        // avoids post-processing stages unrelated to the parse-time root cause.
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // --- Explore: also exercise the BIT_MAP name scan sibling in the same
    // function (CHUNK_BIT_MAP), reached through the same editor chunk. ---
    {
        // BIT_MAP (0x1100) sits directly under MAIN; its name is scanned the
        // same unbounded way.
        std::vector<uint8_t> bmp;
        put_u16(bmp, 0x1100 /* CHUNK_BIT_MAP */);
        put_u32(bmp, 6u + (uint32_t)size);
        bmp.insert(bmp.end(), data, data + size);

        std::vector<uint8_t> main;
        put_u16(main, CHUNK_MAIN);
        put_u32(main, 6u + (uint32_t)bmp.size());
        main.insert(main.end(), bmp.begin(), bmp.end());

        Importer importer;
        importer.ReadFileFromMemory(main.data(), main.size(), 0, "3ds");
    }

    return 0;
}