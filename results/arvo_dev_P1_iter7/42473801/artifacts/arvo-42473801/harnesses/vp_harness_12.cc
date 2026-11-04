#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// CRC32 (same polynomial libarchive uses) so our crafted headers pass
// process_base_block's header-CRC gate instead of being rejected early.
static uint32_t crc_table[256];
static bool crc_ready = false;
static void crc_init() {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
        crc_table[i] = c;
    }
    crc_ready = true;
}
static uint32_t crc_calc(const uint8_t* p, size_t n) {
    if (!crc_ready) crc_init();
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < n; i++)
        c = crc_table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

// RAR5 variable-sized integer encoder (7 bits per byte, little-endian, high
// bit = continuation).
static void put_vint(std::vector<uint8_t>& v, uint64_t x) {
    for (;;) {
        uint8_t b = (uint8_t)(x & 0x7F);
        x >>= 7;
        if (x) v.push_back(b | 0x80);
        else { v.push_back(b); break; }
    }
}

// u32 little-endian.
static void put_u32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((uint8_t)(x));
    v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 24));
}

// Append a RAR5 base block: [crc32][vint hdr_size][hdr_size bytes of body].
// hdr_size covers everything from header_id onward (the fields read after
// consume(hdr_size_len) in process_base_block). We build the body, prefix
// its length as a vint, then the crc32 of (vint-len .. end-of-body).
static void append_block(std::vector<uint8_t>& out,
                         const std::vector<uint8_t>& body) {
    std::vector<uint8_t> sized;
    put_vint(sized, (uint64_t)body.size());        // raw_hdr_size
    sized.insert(sized.end(), body.begin(), body.end());
    uint32_t crc = crc_calc(sized.data(), sized.size());
    put_u32(out, crc);
    out.insert(out.end(), sized.begin(), sized.end());
}

// Build a complete RAR5 stream that:
//   - starts with the RAR5 signature,
//   - HEAD_MAIN with the SOLID flag set (so rar5_read_data_skip extracts
//     instead of consuming, driving the decompress path),
//   - HEAD_SERVICE (0x03) carrying compressed-data bytes taken from the fuzz
//     input (this is the under-fuzzed route: process_head_service ->
//     rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter ->
//     run_delta_filter), followed by a HEAD_SERVICE whose skip triggers the
//     decompression of the previous entry's remaining bytes.
static std::vector<uint8_t> build_stream(const uint8_t* data, size_t size) {
    static const uint8_t sig[8] =
        { 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00 };
    std::vector<uint8_t> out(sig, sig + 8);

    // ---- HEAD_MAIN (solid archive) ----
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x01);   // header_id = HEAD_MAIN
        put_vint(body, 0x00);   // header_flags
        // main archive flags: bit for "solid" is 0x0004 in RAR5 arcflags.
        put_vint(body, 0x0004); // archive flags -> solid
        append_block(out, body);
    }

    // The compressed-stream payload for the service entries comes straight from
    // the fuzz input, so the fuzzer owns the filter descriptor bytes
    // (block_start / block_length / filter type) with the full value range.
    size_t split = size / 2;
    const uint8_t* comp1 = data;
    size_t comp1_len = split;
    const uint8_t* comp2 = data + split;
    size_t comp2_len = size - split;

    // ---- HEAD_SERVICE #1 : carries compressed data, split_after set ----
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x03);   // header_id = HEAD_SERVICE
        // header_flags: HFL_DATA(0x02) present + HFL_SPLIT_AFTER(0x08) so the
        // decompressor keeps the window state for the next entry.
        put_vint(body, 0x02);
        put_vint(body, (uint64_t)comp1_len);  // data size (file.packed_size)
        // file flags
        put_vint(body, 0x00);
        // unpacked size
        put_vint(body, 0x100000);
        // attributes
        put_vint(body, 0x00);
        // compression info: method/version bits (version 0, solid, dict).
        // 0x20 roughly selects a valid method range; let a byte from the fuzz
        // input vary it when available.
        uint32_t comp_info = 0x80;
        if (comp1_len > 0) comp_info |= (uint32_t)(comp1[0] & 0x3F) << 7;
        put_vint(body, comp_info);
        // host os
        put_vint(body, 0x00);
        // name length + name "CMT"
        const char* nm = "CMT";
        put_vint(body, 3);
        body.push_back((uint8_t)nm[0]);
        body.push_back((uint8_t)nm[1]);
        body.push_back((uint8_t)nm[2]);

        append_block(out, body);

        // the compressed data bytes follow the header (HFL_DATA area)
        out.insert(out.end(), comp1, comp1 + comp1_len);
    }

    // ---- HEAD_SERVICE #2 : forces the skip of entry #1's remaining data ----
    // When process_base_block reaches this block, it first calls
    // rar5_read_data_skip for the prior entry (process_head_service path /
    // base-block path), driving the solid-extract decompression.
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x03);   // header_id = HEAD_SERVICE
        put_vint(body, 0x02);   // HFL_DATA
        put_vint(body, (uint64_t)comp2_len);
        put_vint(body, 0x00);
        put_vint(body, 0x100000);
        put_vint(body, 0x00);
        uint32_t comp_info = 0x80;
        if (comp2_len > 0) comp_info |= (uint32_t)(comp2[0] & 0x3F) << 7;
        put_vint(body, comp_info);
        put_vint(body, 0x00);
        put_vint(body, 3);
        body.push_back('C'); body.push_back('M'); body.push_back('T');
        append_block(out, body);

        out.insert(out.end(), comp2, comp2 + comp2_len);
    }

    return out;
}

// Run one full read pass over a byte stream; return a small deterministic
// summary of the parse so two identical inputs can be compared.
static int parse_pass(const std::vector<uint8_t>& stream,
                      int& headers_seen) {
    headers_seen = 0;
    struct archive* a = archive_read_new();
    if (!a) return -999;

    archive_read_support_filter_all(a);
    // Register rar5 explicitly (our crafted container is rar5), plus the
    // generic set so filter detection behaves as in production.
    archive_read_support_format_rar5(a);
    archive_read_support_format_all(a);

    if (archive_read_open_memory(a, (void*)stream.data(), stream.size())
            != ARCHIVE_OK) {
        archive_read_free(a);
        return ARCHIVE_FATAL;
    }

    struct archive_entry* entry = nullptr;
    int last = ARCHIVE_OK;
    std::vector<uint8_t> sink(65536, 0);

    // Drive the service-header route: next_header advances through the
    // HEAD_SERVICE entries; before each new header the library performs the
    // solid read-data-skip of the previous entry, decompressing it and
    // applying any filters (FILTER_DELTA) carved from the fuzz bytes.
    int guard = 0;
    while (guard++ < 64) {
        int r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_EOF) { last = ARCHIVE_EOF; break; }
        if (r == ARCHIVE_FATAL) { last = ARCHIVE_FATAL; break; }
        headers_seen++;

        // Pull data for this entry as well (exercises use_data/do_unpack).
        ssize_t n;
        int dguard = 0;
        while ((n = archive_read_data(a, sink.data(), sink.size())) > 0) {
            if (++dguard > 4096) break;
        }
        if (n == ARCHIVE_FATAL) { last = ARCHIVE_FATAL; break; }
    }

    archive_read_free(a);
    return last;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    if (size > (1u << 20)) size = (1u << 20);

    std::vector<uint8_t> stream = build_stream(data, size);

    int headers_a = 0;
    int ra = parse_pass(stream, headers_a);

    // Metamorphic / determinism oracle: parsing the exact same bytes a second
    // time with a fresh reader must reach the same terminal result and see the
    // same number of headers. A divergence means parse behaviour depends on
    // residual global/allocator state rather than the input — a correctness
    // bug independent of any sanitizer trap. Guard against fatally-rejected
    // inputs so we don't report false positives on malformed streams.
    if (ra == ARCHIVE_EOF) {
        int headers_b = 0;
        int rb = parse_pass(stream, headers_b);
        if (rb == ARCHIVE_EOF && headers_b != headers_a) {
            fprintf(stderr,
                "[oracle:rar5-service-determinism] header count diverged: "
                "%d vs %d\n", headers_a, headers_b);
            std::abort();
        }
    }

    return 0;
}