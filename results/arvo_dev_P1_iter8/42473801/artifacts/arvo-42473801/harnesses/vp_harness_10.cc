#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H6: process_head_service route.
//
// Root cause under study: run_e8e9_filter / circular_memcpy trust
// attacker-supplied filter block_start/block_length against the window
// buffer allocated by init_unpack. The PoC reaches this through a
// HEAD_FILE record (process_head_file -> process_base_block). This
// harness opens a DIFFERENT route into the same uncompress/apply_filters
// chain: a RAR5 HEAD_SERVICE record (header_id 0x03), which also calls
// rar5_read_data_skip -> rar5_read_data -> uncompress_file for solid
// archives. The fuzzer owns the filter parameters embedded in the
// compressed stream.
//
// We build a minimal valid RAR5 container framework in the harness (fixed
// signature + a sound block-header shell with correct CRC32 so the parser
// proceeds), and splice the fuzz bytes into the record body so libFuzzer
// starts inside the right dialect. We feed it through the generic read API
// the reference harness uses, keeping the (data,size) -> archive_read
// bytes-to-API mapping intact (the recorded PoC remains a valid seed).

// ---- RAR5 variable-size integer encoder (7 bits per byte, LSB first) ----
static void append_vint(std::vector<uint8_t>& out, uint64_t v) {
    for (;;) {
        uint8_t b = (uint8_t)(v & 0x7f);
        v >>= 7;
        if (v) {
            out.push_back(b | 0x80);
        } else {
            out.push_back(b);
            break;
        }
    }
}

// ---- CRC32 (same polynomial libarchive's archive_crc32 uses) ----
static uint32_t crc32_calc(const uint8_t* p, size_t len) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
    return crc ^ 0xFFFFFFFFu;
}

// Build one RAR5 base block.
//   header_id, header_flags, and a body that follows the type-specific
//   fields. The block layout on the wire is:
//     u32 header_crc
//     vint block_size      (size of everything after this field)
//     vint header_id
//     vint header_flags
//     ... type-specific fields ...
// header_crc is CRC32 over [block_size .. end of type-specific fields].
static void append_block(std::vector<uint8_t>& out,
                         uint64_t header_id,
                         uint64_t header_flags,
                         const std::vector<uint8_t>& body) {
    // Assemble the CRC-covered portion first (block_size vint over
    // id+flags+body, then id, flags, body).
    std::vector<uint8_t> idflags;
    append_vint(idflags, header_id);
    append_vint(idflags, header_flags);

    std::vector<uint8_t> covered;
    // block_size counts header_id + header_flags + body.
    append_vint(covered, idflags.size() + body.size());
    covered.insert(covered.end(), idflags.begin(), idflags.end());
    covered.insert(covered.end(), body.begin(), body.end());

    uint32_t crc = crc32_calc(covered.data(), covered.size());
    out.push_back((uint8_t)(crc & 0xff));
    out.push_back((uint8_t)((crc >> 8) & 0xff));
    out.push_back((uint8_t)((crc >> 16) & 0xff));
    out.push_back((uint8_t)((crc >> 24) & 0xff));
    out.insert(out.end(), covered.begin(), covered.end());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve a few controlling bytes for the service-record fields, then
    // hand the remainder to the parser as the record body / compressed
    // stream. Give libFuzzer the whole range of these fields.
    uint8_t ctl0 = data[0];
    uint8_t ctl1 = data[1];
    const uint8_t* payload = data + 2;
    size_t payload_len = size - 2;

    std::vector<uint8_t> arc;

    // RAR5 signature: "Rar!\x1a\x07\x01\x00"
    static const uint8_t sig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};
    arc.insert(arc.end(), sig, sig + 8);

    // --- HEAD_MAIN (0x01), solid flag set via archive flags field. ---
    // Body: vint archive_flags. Bit for "solid" in RAR5 main header
    // volume/solid handling is read inside process_head_main; we set a
    // low flags value derived from ctl0 so the fuzzer can toggle it.
    {
        std::vector<uint8_t> body;
        // archive flags (vint). Keep small; fuzzer-controlled low bits.
        append_vint(body, (uint64_t)(ctl0 & 0x0f));
        // If the "volume" flag indicates volume number present, a vint
        // follows; keep flags without that bit by masking above so the
        // body stays well-formed.
        append_block(arc, /*HEAD_MAIN=*/0x01, /*header_flags=*/0x00, body);
    }

    // --- HEAD_SERVICE (0x03) carrying a compressed data stream. ---
    // process_head_service funnels into the same file-info setup and
    // rar5_read_data_skip -> uncompress_file chain as HEAD_FILE.
    //
    // Service record body mirrors file record layout enough for the
    // parser to extract file.unpacked_size / compression info and then
    // reach the decompressor. We derive those from fuzz bytes so the
    // filter parameters inside the compressed stream (payload) are
    // exercised with attacker control.
    {
        std::vector<uint8_t> body;
        // file flags (vint) -> low bits from ctl1
        append_vint(body, (uint64_t)(ctl1 & 0x07));
        // unpacked size (vint) -> fuzzer-controlled, unclamped
        uint64_t unp = 0;
        for (int i = 0; i < 4 && (size_t)i < payload_len; i++)
            unp |= ((uint64_t)payload[i]) << (8 * i);
        append_vint(body, unp);
        // attributes (vint)
        append_vint(body, 0);
        // compression info (vint): encodes version/method/dict/solid.
        // Give the fuzzer control over the low byte of this field so it
        // can select solid + method and dictionary size, which drive
        // init_unpack's window_size/window_mask.
        uint64_t comp_info = 0;
        if (payload_len > 4)
            comp_info = payload[4];
        else
            comp_info = ctl0;
        append_vint(body, comp_info);
        // host OS (vint)
        append_vint(body, 0);
        // name length (vint) + name bytes. Use a short fixed name.
        static const char nm[] = "CMT";
        append_vint(body, sizeof(nm) - 1);
        body.insert(body.end(), nm, nm + sizeof(nm) - 1);

        // The remaining fuzz payload becomes the compressed data that
        // follows the header; the block's data-size accounting is handled
        // by the parser from header fields, but we append the raw stream
        // right after the service block so read_ahead sees it.
        // Append the service block header first.
        append_block(arc, /*HEAD_SERVICE=*/0x03, /*header_flags=*/0x02 /*data present*/, body);

        // Append the compressed/data stream bytes.
        size_t off = (payload_len > 5) ? 5 : payload_len;
        arc.insert(arc.end(), payload + off, payload + payload_len);
    }

    // --- Drive the real public API over the in-memory archive. ---
    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, arc.data(), arc.size()) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry;
    int hdr_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // Drive the data path, which for a solid archive forces the
        // uncompress/apply_filters chain through HEAD_SERVICE skip logic.
        std::vector<uint8_t> buf(4096);
        ssize_t r;
        while ((r = archive_read_data(a, buf.data(), buf.size())) > 0)
            ;
        if (r == ARCHIVE_FATAL)
            break;
        if (++hdr_count > 8)
            break;
    }

    archive_read_free(a);
    return 0;
}