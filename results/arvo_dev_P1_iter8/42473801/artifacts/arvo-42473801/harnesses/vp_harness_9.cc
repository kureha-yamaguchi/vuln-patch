#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Minimal CRC32 (same polynomial as zlib/libarchive) so our crafted
// RAR5 base-block headers pass process_base_block's CRC check and the
// parser actually enters process_head_service instead of bailing early.
static uint32_t crc32_calc(const uint8_t* p, size_t n) {
    static uint32_t table[256];
    static int init = 0;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        init = 1;
    }
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++)
        c = table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

// Append a RAR5 variable-sized integer (LEB128-style, 7 bits per byte).
static void put_var(std::vector<uint8_t>& v, uint64_t x) {
    for (;;) {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x) { v.push_back(b | 0x80); }
        else { v.push_back(b); break; }
    }
}

// Build one RAR5 base block: [u32 CRC][var hdr_size][hdr_size bytes ...]
// where the header body starts with var header_id, var header_flags.
static void put_base_block(std::vector<uint8_t>& out,
                           uint64_t header_id,
                           uint64_t header_flags,
                           const std::vector<uint8_t>& extra,
                           uint64_t data_size,
                           const std::vector<uint8_t>& data) {
    // Build the header body (everything that is CRC-protected and whose
    // length is counted by hdr_size, excluding the hdr_size var itself).
    std::vector<uint8_t> body;
    put_var(body, header_id);
    put_var(body, header_flags);
    // If HFL_DATA (0x02) is set, a var data_size follows in the header.
    if (header_flags & 0x02)
        put_var(body, data_size);
    for (uint8_t b : extra) body.push_back(b);

    // hdr_size counts the body bytes.
    std::vector<uint8_t> hdr_size_enc;
    put_var(hdr_size_enc, body.size());

    // CRC is computed over hdr_size_enc + body (the whole header region
    // read_ahead covers: raw_hdr_size + hdr_size_len).
    std::vector<uint8_t> crc_region;
    crc_region.insert(crc_region.end(), hdr_size_enc.begin(), hdr_size_enc.end());
    crc_region.insert(crc_region.end(), body.begin(), body.end());
    uint32_t crc = crc32_calc(crc_region.data(), crc_region.size());

    out.push_back(crc & 0xFF);
    out.push_back((crc >> 8) & 0xFF);
    out.push_back((crc >> 16) & 0xFF);
    out.push_back((crc >> 24) & 0xFF);
    out.insert(out.end(), hdr_size_enc.begin(), hdr_size_enc.end());
    out.insert(out.end(), body.begin(), body.end());

    // The data stream (bytes_remaining) follows the header, uncounted by CRC.
    out.insert(out.end(), data.begin(), data.end());
}

struct Buffer {
    const uint8_t* buf;
    size_t len;
};

static ssize_t reader_callback(struct archive* a, void* client_data,
                               const void** block) {
    (void)a;
    Buffer* buffer = reinterpret_cast<Buffer*>(client_data);
    *block = buffer->buf;
    ssize_t len = (ssize_t)buffer->len;
    buffer->len = 0;
    return len;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Carve controlling fields explicitly, giving the fuzzer the whole range.
    // We need a little headroom for our scaffold fields.
    if (size < 8)
        return 0;

    // --- Controlling fields for the HEAD_SERVICE route ---
    // These feed the compressed stream / filter descriptor parameters that
    // run_e8e9_filter trusts (block_start / block_length) via the solid
    // uncompress path reached from process_head_service -> rar5_read_data_skip.
    uint64_t svc_flags = 0x02;                 // HFL_DATA so service carries data
    uint64_t svc_data_size = data[0] |         // attacker-chosen data size
                             ((uint64_t)data[1] << 8);

    // The remainder of the fuzz input becomes BOTH the HEAD_SERVICE extra
    // header area and the compressed data stream following it. We keep the
    // whole range so the fuzzer can shape filter descriptors freely.
    const uint8_t* payload = data + 2;
    size_t payload_len = size - 2;

    // Split payload: a small part into the service header "extra" (name,
    // service fields, etc. that the parser skips over) and the rest as the
    // actual compressed data stream that do_uncompress_file consumes.
    size_t extra_len = payload_len / 4;
    if (extra_len > 64) extra_len = 64;
    std::vector<uint8_t> svc_extra(payload, payload + extra_len);

    std::vector<uint8_t> svc_data(payload + extra_len, payload + payload_len);
    // If the fuzzer didn't give us enough data for bytes_remaining, cap the
    // declared size so we don't just trivially EOF before unpacking starts.
    if (svc_data_size > svc_data.size())
        svc_data_size = svc_data.size();

    std::vector<uint8_t> archive_bytes;

    // RAR5 signature: "Rar!\x1a\x07\x01\x00"
    static const uint8_t sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
    archive_bytes.insert(archive_bytes.end(), sig, sig + 8);

    // HEAD_MAIN (0x01) with the "solid" archive flag so that
    // rar5_read_data_skip takes the extract-and-dispose branch (the path that
    // reaches do_uncompress_file -> apply_filters -> run_*_filter).
    {
        std::vector<uint8_t> main_extra;
        // archive flags var: bit for "solid" is handled inside process_head_main.
        // Provide a small archive-flags field; use a volume/solid-ish value.
        // process_head_main reads a var "archive_flags"; set solid bit (0x04
        // in RAR5 main archive flags). Parser reads it with read_var.
        std::vector<uint8_t> main_body;
        put_var(main_body, 0x0004 /* ARCHIVE_FLAG_SOLID-ish archive flags */);
        // process_base_block for HEAD_MAIN: header_flags then archive flags.
        put_base_block(archive_bytes, /*header_id=*/0x01, /*header_flags=*/0x00,
                       main_body, /*data_size=*/0, /*data=*/{});
    }

    // HEAD_SERVICE (0x03) carrying compressed data with (fuzzer-owned)
    // filter / compression parameters. This is the NEW ROUTE: the service
    // record reaches rar5_read_data_skip via process_head_service.
    put_base_block(archive_bytes, /*header_id=*/0x03,
                   /*header_flags=*/svc_flags, svc_extra,
                   svc_data_size, svc_data);

    // A trailing HEAD_FILE-style block gives the reader a reason to skip the
    // service data (process_base_block skips unprocessed data for the next
    // record), forcing the solid-skip / uncompress path to actually run.
    {
        std::vector<uint8_t> file_extra(payload,
                                        payload + (extra_len > 16 ? 16 : extra_len));
        put_base_block(archive_bytes, /*header_id=*/0x02,
                       /*header_flags=*/0x02, file_extra,
                       /*data_size=*/svc_data.size(), svc_data);
    }

    // --- Drive the real public API, diverging from the reference harness by
    // using archive_read_data_block as the data-draining call. ---
    struct archive* a = archive_read_new();
    if (!a)
        return 0;

    archive_read_support_filter_all(a);
    // Explicitly request the RAR5 format (route-specific entry point).
    archive_read_support_format_rar5(a);
    archive_read_support_format_all(a);

    Buffer buffer = {archive_bytes.data(), archive_bytes.size()};

    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry* entry;
    int hdr_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // Drain the entry's data via archive_read_data_block (sibling drain
        // API) which drives do_unpack -> uncompress_file for the service/file
        // records and thus apply_filters -> run_filter -> circular_memcpy.
        const void* b;
        size_t s;
        la_int64_t off;
        int r;
        int guard = 0;
        while ((r = archive_read_data_block(a, &b, &s, &off)) == ARCHIVE_OK) {
            if (++guard > 4096)
                break;
        }
        if (r == ARCHIVE_FATAL)
            break;

        // Also exercise the explicit skip path (reaches rar5_read_data_skip
        // directly for solid archives).
        archive_read_data_skip(a);

        if (++hdr_count > 32)
            break;
    }

    archive_read_free(a);
    return 0;
}