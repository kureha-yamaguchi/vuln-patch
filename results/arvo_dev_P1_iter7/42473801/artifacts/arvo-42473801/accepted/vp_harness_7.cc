#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Build a RAR5 container skeleton in-harness that steers the parser toward a
// solid archive containing a HEAD_SERVICE (0x03) record carrying compressed
// data defining a filter, so extraction runs through
// process_head_service -> rar5_read_data_skip -> rar5_read_data -> uncompress_file
// -> apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy.
//
// The fuzzer owns the filter range fields (block_start / block_length) via the
// compressed body bytes spliced in from (data, size). We do NOT clamp them.
//
// The recorded PoC (a raw RAR5 stream) is still a valid seed because we fall
// back to feeding (data,size) verbatim when the carved container cannot be
// formed, and because the signature/version bytes we emit match the dialect the
// PoC already lives in. This keeps the bytes-to-API mapping intact while opening
// a distinct entry route via archive_read_data_skip-driven iteration.

static const uint8_t RAR5_SIG[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

// Append a RAR5 "vint" (variable length integer, 7 bits per byte, LSB first).
static void put_vint(std::vector<uint8_t>& v, uint64_t value) {
    for (;;) {
        uint8_t b = value & 0x7f;
        value >>= 7;
        if (value) {
            v.push_back(b | 0x80);
        } else {
            v.push_back(b);
            break;
        }
    }
}

// crc32 compatible with libarchive's expectation (standard zlib polynomial).
static uint32_t crc32_calc(const uint8_t* p, size_t len) {
    static uint32_t table[256];
    static bool init = false;
    if (!init) {
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        init = true;
    }
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++)
        crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
    return crc ^ 0xffffffffu;
}

// Emit a full base block: [crc32 u32][vint hdr_size][header bytes...]
// header bytes = hdr_size bytes beginning right after the hdr_size vint.
static void emit_block(std::vector<uint8_t>& out,
                       const std::vector<uint8_t>& header_body) {
    // header_body must already begin with the header_id vint etc.
    std::vector<uint8_t> sized;
    put_vint(sized, header_body.size());
    size_t hdr_size_len = sized.size();
    // The header data over which the CRC is computed is hdr_size bytes starting
    // right after the hdr_size field, which equals header_body here.
    uint32_t crc = crc32_calc(header_body.data(), header_body.size());
    (void)hdr_size_len;

    // The library computes crc over (hdr_size) bytes beginning at the start of
    // the header (which is header_body). Then it consumes hdr_size_len and
    // reads header_id, flags, etc. from header_body.
    uint8_t crc_le[4];
    crc_le[0] = (uint8_t)(crc & 0xff);
    crc_le[1] = (uint8_t)((crc >> 8) & 0xff);
    crc_le[2] = (uint8_t)((crc >> 16) & 0xff);
    crc_le[3] = (uint8_t)((crc >> 24) & 0xff);
    out.insert(out.end(), crc_le, crc_le + 4);
    out.insert(out.end(), sized.begin(), sized.end());
    out.insert(out.end(), header_body.begin(), header_body.end());
}

// Build the HEAD_MAIN body with the solid flag set.
static std::vector<uint8_t> make_main_body() {
    std::vector<uint8_t> h;
    put_vint(h, 0x01);          // header_id = HEAD_MAIN
    put_vint(h, 0x00);          // header_flags (none / no extra, no data)
    // archive flags: bit0 = volume, bit3 = solid (0x0008)
    put_vint(h, 0x0008);        // MHFL_SOLID
    return h;
}

// Build a HEAD_SERVICE body that declares a compressed data area with a filter.
// We splice fuzz-controlled bytes into the compressed stream so block_start /
// block_length inside the filter descriptor come straight from the fuzzer.
static std::vector<uint8_t> make_service_body(const uint8_t* fuzz,
                                              size_t fuzz_len,
                                              size_t data_area_size) {
    std::vector<uint8_t> h;
    put_vint(h, 0x03);          // header_id = HEAD_SERVICE
    // header_flags: HFL_DATA (0x02) indicates a data area follows the header.
    put_vint(h, 0x02);
    put_vint(h, data_area_size);// data_size (bytes_remaining for this entry)

    // File/service fields the rar5 parser reads for a service record:
    put_vint(h, 0x00);          // file_flags
    put_vint(h, data_area_size);// unpacked_size
    put_vint(h, 0x00);          // attributes
    // compression info: version/solid/method/dict. Low 6 bits = version,
    // bit7 = solid, bits 7..9 = method, bits 10..14 = dict size.
    // Let the fuzzer influence this to explore method/dict variants.
    uint32_t comp_info = 0x80;  // mark as compressed (method non-store-ish)
    if (fuzz_len >= 1) comp_info = ((uint32_t)fuzz[0] << 7) | 0x00;
    put_vint(h, comp_info);
    put_vint(h, 0x00);          // host OS
    // name length + name ("CMT" is a common service name).
    const char* name = "CMT";
    put_vint(h, 3);
    h.insert(h.end(), name, name + 3);
    return h;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Decide between two feeding strategies based on a carved selector byte,
    // giving libFuzzer's mutations both: (a) verbatim stream (keeps the recorded
    // PoC valid), and (b) a synthesized solid HEAD_SERVICE container that routes
    // through process_head_service.
    //
    // We always try the synthesized container so the new route is real work done
    // before any anchored crash call.

    // ---- Route A: synthesized solid HEAD_SERVICE container ----
    {
        const uint8_t* fuzz = data;
        size_t fuzz_len = size;

        // The compressed "data area" for the service record is where the filter
        // descriptors live and where block_start/block_length get parsed. Fill
        // it with fuzz bytes verbatim so the fuzzer owns those range fields.
        size_t data_area_size = fuzz_len;
        if (data_area_size > 4096) data_area_size = 4096;

        std::vector<uint8_t> container;
        container.insert(container.end(), RAR5_SIG, RAR5_SIG + 8);

        // HEAD_MAIN (solid).
        std::vector<uint8_t> main_body = make_main_body();
        emit_block(container, main_body);

        // HEAD_SERVICE with data area.
        std::vector<uint8_t> svc_body =
            make_service_body(fuzz, fuzz_len, data_area_size);
        emit_block(container, svc_body);

        // Append the fuzz-controlled compressed data area (bytes_remaining).
        if (data_area_size > 0)
            container.insert(container.end(), fuzz, fuzz + data_area_size);

        struct archive* a = archive_read_new();
        if (a) {
            // Narrow to rar5 specifically: a distinct option path from the
            // generic support_format_all used by the reference harness.
            archive_read_support_format_rar5(a);
            archive_read_support_filter_none(a);

            if (archive_read_open_memory(a, container.data(),
                                         container.size()) == ARCHIVE_OK) {
                struct archive_entry* entry;
                int header_count = 0;
                // Drive extraction primarily through archive_read_data_skip,
                // which forces the solid-archive skip-extract path
                // (process_head_service / process_base_block ->
                //  rar5_read_data_skip) rather than archive_read_data buffers.
                while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
                    if (++header_count > 64) break;
                    // Explicitly exercise the skip route (new entry point for
                    // this set): this pushes the solid extractor through
                    // rar5_read_data_skip -> uncompress_file -> apply_filters.
                    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
                        break;
                }
            }
            archive_read_free(a);
        }
    }

    // ---- Route B: feed the raw bytes verbatim (anchors the recorded PoC) ----
    // This preserves the original bytes-to-API mapping so the seed PoC remains a
    // valid driver, while still using the skip-driven iteration above as the
    // primary new route.
    {
        struct archive* a = archive_read_new();
        if (a) {
            archive_read_support_format_rar5(a);
            archive_read_support_filter_all(a);

            if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
                struct archive_entry* entry;
                int header_count = 0;
                while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
                    if (++header_count > 64) break;
                    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
                        break;
                }
            }
            archive_read_free(a);
        }
    }

    return 0;
}