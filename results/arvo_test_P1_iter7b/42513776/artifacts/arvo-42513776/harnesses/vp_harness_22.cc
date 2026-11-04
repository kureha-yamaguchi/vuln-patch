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

// H8 route: Discreet3DSImporter::ParseObjectChunk.
//
// We build a valid 3DS binary container in the harness and splice the fuzz
// bytes into the OBJBLOCK (and BIT_MAP) name-string fields. ParseObjectChunk
// scans those strings with `while (stream->GetI1()) ++cnt;` assuming a NUL
// terminator exists before end-of-data -- the same "scan trusts a terminator
// that may be absent" root cause as the MD5 header scan. By letting the fuzzer
// own the string bytes (and letting the chunk run to EOF with no 0 byte), we
// drive THIS site to see an unterminated string at end-of-file.
//
// We pass pHint "3ds" so the importer routes straight into the 3DS loader
// branch, starting the fuzzer inside the right dialect.

namespace {

// 3DS chunk IDs (from the 3DS format spec, as used by Discreet3DSImporter).
enum : uint16_t {
    CHUNK_MAIN       = 0x4D4D,
    CHUNK_OBJMESH    = 0x3D3D, // "3D editor chunk" (version-level container)
    CHUNK_OBJBLOCK   = 0x4000, // named object block
    CHUNK_BIT_MAP    = 0x1100, // background bitmap
    CHUNK_VERSION    = 0x0002,
};

struct Builder {
    std::vector<uint8_t> buf;

    void u16(uint16_t v) {
        buf.push_back((uint8_t)(v & 0xFF));
        buf.push_back((uint8_t)((v >> 8) & 0xFF));
    }
    void u32(uint32_t v) {
        buf.push_back((uint8_t)(v & 0xFF));
        buf.push_back((uint8_t)((v >> 8) & 0xFF));
        buf.push_back((uint8_t)((v >> 16) & 0xFF));
        buf.push_back((uint8_t)((v >> 24) & 0xFF));
    }
    void raw(const uint8_t *p, size_t n) {
        buf.insert(buf.end(), p, p + n);
    }
    size_t pos() const { return buf.size(); }

    // patch a previously-written u32 at offset
    void patch_u32(size_t off, uint32_t v) {
        buf[off + 0] = (uint8_t)(v & 0xFF);
        buf[off + 1] = (uint8_t)((v >> 8) & 0xFF);
        buf[off + 2] = (uint8_t)((v >> 16) & 0xFF);
        buf[off + 3] = (uint8_t)((v >> 24) & 0xFF);
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One static init to keep per-input work minimal.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Need at least one byte to select the sub-chunk kind; keep the rest as
    // the unterminated name payload.
    if (size < 1) {
        return 0;
    }

    // Carve a selector; the whole remaining range is the attacker-controlled
    // name string that is spliced directly into the chunk, with NO guaranteed
    // trailing 0 byte.
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    const size_t payload_len = size - 1;

    // Choose which named-string chunk to emit; both share the same unbounded
    // GetI1() scan in ParseObjectChunk.
    const bool use_bitmap = (selector & 1) != 0;

    Builder b;

    // --- MAIN chunk ---
    b.u16(CHUNK_MAIN);
    const size_t main_len_off = b.pos();
    b.u32(0); // placeholder length, patched below

    // version sub-chunk (optional but makes the container realistic)
    b.u16(CHUNK_VERSION);
    b.u32(6 + 4);        // header(6) + 4 bytes of version
    b.u32(3);            // version number

    // --- 3D editor chunk (OBJMESH / 0x3D3D) ---
    b.u16(CHUNK_OBJMESH);
    const size_t objmesh_len_off = b.pos();
    b.u32(0); // placeholder length, patched below

    if (use_bitmap) {
        // BIT_MAP: parsed inside ParseObjectChunk, same unbounded name scan.
        b.u16(CHUNK_BIT_MAP);
        const size_t bm_len_off = b.pos();
        b.u32(0); // placeholder

        // Splice fuzz bytes as the (possibly) unterminated bitmap name.
        if (payload_len) {
            b.raw(payload, payload_len);
        }
        // Deliberately do NOT append a terminating 0 byte: let the string run
        // to the declared chunk end / EOF so the GetI1() loop must honor bounds.
        const uint32_t bm_total = (uint32_t)(b.pos() - bm_len_off + 2 /* the id */ - 2);
        // chunk length includes the 2-byte id + 4-byte length + body.
        b.patch_u32(bm_len_off, 6u + (uint32_t)payload_len);
        (void)bm_total;
    } else {
        // OBJBLOCK: the exact case in the crash report's sibling.
        b.u16(CHUNK_OBJBLOCK);
        const size_t ob_len_off = b.pos();
        b.u32(0); // placeholder

        // Splice fuzz bytes as the (possibly) unterminated object name.
        if (payload_len) {
            b.raw(payload, payload_len);
        }
        // No terminating 0 byte: the name "runs to EOF" as intended by H8.
        b.patch_u32(ob_len_off, 6u + (uint32_t)payload_len);
    }

    // Patch OBJMESH length = everything from its header to current end.
    b.patch_u32(objmesh_len_off, (uint32_t)(b.pos() - (objmesh_len_off - 2)));

    // Patch MAIN length = whole buffer from main header to end.
    b.patch_u32(main_len_off, (uint32_t)(b.pos() - (main_len_off - 2)));

    // Drive the real public API into the 3DS loader branch via pHint.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            b.buf.data(), b.buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "3ds");
        (void)sc;
    }

    // Also run the raw fuzz bytes through the generic path with no hint, so the
    // fuzzer can still mutate toward the MD5 anchor and other dialects. This is
    // real additional work driven by the same input before/around the anchored
    // 3DS call above.
    {
        Importer importer2;
        const aiScene *sc2 = importer2.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc2;
    }

    return 0;
}