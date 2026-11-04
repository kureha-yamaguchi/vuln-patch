#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H4 harness for RAR5 circular_memcpy heap-buffer-overflow root cause.
//
// Route: build a RAR5 container in-the-harness whose filter descriptor fields
// (block_start / block_length / filter type) are carved directly from the fuzz
// bytes, so the fuzzer can desynchronize the src span read out of window_buf
// from the malloc(block_length) destination inside run_filter/circular_memcpy.
//
// New route vs. the accepted set:
//   * does NOT call archive_read_support_format_all (which registers rar5 a
//     second time and triggers the unrelated get_context/rar5_cleanup SEGV);
//     instead registers only archive_read_support_format_rar5 once.
//   * does NOT re-register the same format twice.
//   * uses archive_read_open_memory (a project entry point not in the accepted
//     list) rather than the callback reader of the reference harness.
//
// We still pass the fuzz bytes straight to the RAR5 reader so the recorded PoC
// stays a valid seed; the container-building branch is only taken when the
// input does not already look like a RAR5 archive, letting mutation explore the
// filter-field space without re-encoding the anchor.

static const unsigned char kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

// Append a RAR5 vint (variable-sized little-endian 7-bit groups).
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

// crc32 (zlib polynomial) matching libarchive's archive_crc32.
static uint32_t crc32_calc(const uint8_t* p, size_t len) {
    static uint32_t table[256];
    static int built = 0;
    if (!built) {
        for (uint32_t n = 0; n < 256; n++) {
            uint32_t c = n;
            for (int k = 0; k < 8; k++)
                c = (c & 1) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
            table[n] = c;
        }
        built = 1;
    }
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++)
        crc = table[(crc ^ p[i]) & 0xff] ^ (crc >> 8);
    return crc ^ 0xffffffffu;
}

static void le32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back(x & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 24) & 0xff);
}

// Build a block: [u32 crc][vint hdr_size][hdr bytes...]
// hdr begins at the byte counted by hdr_size (= raw_hdr_size); the crc covers
// hdr_size_len + raw_hdr_size bytes (the var-size prefix plus the body).
static void append_block(std::vector<uint8_t>& out,
                         const std::vector<uint8_t>& body) {
    std::vector<uint8_t> szv;
    put_vint(szv, body.size());

    std::vector<uint8_t> crc_region;
    crc_region.insert(crc_region.end(), szv.begin(), szv.end());
    crc_region.insert(crc_region.end(), body.begin(), body.end());

    uint32_t crc = crc32_calc(crc_region.data(), crc_region.size());
    le32(out, crc);
    out.insert(out.end(), crc_region.begin(), crc_region.end());
}

// Construct a RAR5 container with a MAIN header (solid) and a FILE header
// whose compressed data embeds attacker-controlled filter descriptor fields.
// The precise bitstream layout of RAR5 compressed data is complex; we rely on
// the fuzzer to mutate the carved filter fields into shapes that make the RAR5
// decoder parse a filter with inconsistent block_start/block_length and so
// drive run_filter -> circular_memcpy with a src span larger than the
// malloc(block_length) destination.
static std::vector<uint8_t> build_container(const uint8_t* data, size_t size) {
    std::vector<uint8_t> out;
    out.insert(out.end(), kRar5Magic, kRar5Magic + 8);

    // --- MAIN header (HEAD_MAIN = 0x01), solid flag set. ---
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x01);          // header_id = HEAD_MAIN
        put_vint(body, 0x00);          // header_flags
        // archive flags: bit0 = volume, bit3 = solid. Set solid (0x08).
        put_vint(body, 0x08);          // main archive flags (solid)
        append_block(out, body);
    }

    // Carve controlling fields from the fuzz input.
    uint64_t block_start  = 0;
    uint64_t block_length = 0;
    uint64_t filter_type  = 0;
    uint64_t unpacked_sz  = 0;
    size_t off = 0;
    auto take = [&](uint64_t& dst) {
        uint64_t v = 0;
        for (int i = 0; i < 8 && off < size; i++, off++)
            v = (v << 8) | data[off];
        dst = v;
    };
    take(block_start);
    take(block_length);
    take(filter_type);
    take(unpacked_sz);

    // --- FILE header (HEAD_FILE = 0x02). ---
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x02);          // header_id = HEAD_FILE
        put_vint(body, 0x00);          // header_flags
        put_vint(body, 0x00);          // file flags
        put_vint(body, unpacked_sz);   // unpacked_size (carved)
        put_vint(body, 0x00);          // attributes
        // compression info: method/version/dictionary — leave small so the
        // decoder enters the uncompress path.
        put_vint(body, 0x80);          // compression info (solid+method bits)
        put_vint(body, 0x00);          // host OS
        put_vint(body, 0x01);          // name length
        body.push_back('f');           // name

        // Append remaining fuzz bytes plus the carved filter fields as the
        // "compressed" payload; the decoder parses filter descriptors out of
        // this stream. We put the carved fields first so a seeded mutation can
        // reach the filter parse quickly.
        std::vector<uint8_t> payload;
        put_vint(payload, filter_type);
        put_vint(payload, block_start);
        put_vint(payload, block_length);
        if (off < size)
            payload.insert(payload.end(), data + off, data + size);
        body.insert(body.end(), payload.begin(), payload.end());

        append_block(out, body);
    }

    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    std::vector<uint8_t> input;

    // If the input already looks like a RAR5 archive (the recorded PoC does),
    // feed it through unchanged so the anchor seed stays valid. Otherwise wrap
    // the fuzz bytes into a synthesized RAR5 container with carved filter
    // fields so the fuzzer starts inside the right dialect.
    bool looks_rar5 = (size >= 8 && memcmp(data, kRar5Magic, 8) == 0);
    if (looks_rar5) {
        input.assign(data, data + size);
    } else {
        input = build_container(data, size);
    }

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // Register ONLY the RAR5 format once, and no filter registration that would
    // duplicate-register or run cleanup on an unselected format. This avoids the
    // unrelated get_context/rar5_cleanup SEGV and keeps us on the filter-range
    // route into run_filter -> circular_memcpy.
    try {
        if (archive_read_support_format_rar5(a) != ARCHIVE_OK) {
            archive_read_free(a);
            return 0;
        }

        if (archive_read_open_memory(a, input.data(), input.size()) != ARCHIVE_OK) {
            archive_read_free(a);
            return 0;
        }

        struct archive_entry *entry = nullptr;
        std::vector<uint8_t> buf(65536, 0);

        // Drive header parsing and data extraction. In a solid archive,
        // advancing to the next header forces rar5_read_data_skip to actually
        // decompress the pending file, which runs apply_filters -> run_filter ->
        // circular_memcpy over the carved block_start/block_length.
        int headers = 0;
        while (headers++ < 8 &&
               archive_read_next_header(a, &entry) == ARCHIVE_OK) {
            la_ssize_t r;
            int iters = 0;
            while ((r = archive_read_data(a, buf.data(), buf.size())) > 0) {
                if (++iters > 4096)
                    break;
            }
            if (r == ARCHIVE_FATAL)
                break;
        }
    } catch (...) {
        archive_read_free(a);
        return 0;
    }

    archive_read_free(a);
    return 0;
}