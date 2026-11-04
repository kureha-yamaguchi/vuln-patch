#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// RAR5 8-byte signature.
static const uint8_t kRar5Sig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};

// Append a RAR5 variable-sized integer (base-128, little-endian, high bit = continue).
static void put_vint(std::vector<uint8_t>& v, uint64_t n) {
    for (;;) {
        uint8_t b = (uint8_t)(n & 0x7f);
        n >>= 7;
        if (n) v.push_back(b | 0x80);
        else { v.push_back(b); break; }
    }
}

// crc32 (same polynomial libarchive verifies the header with). We let the library
// recompute/verify; to pass process_base_block's CRC gate we must put a correct
// CRC32 of the header body. Implement a standard zlib crc32 here just to build
// a container the parser accepts (this is container construction, not API reimpl).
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
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++)
        c = table[(c ^ p[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

// Emit a base block: [crc32 u32][vint header_size][header_body...]
// header_size covers everything after the size field (i.e. body length).
static void put_base_block(std::vector<uint8_t>& out, const std::vector<uint8_t>& body) {
    // Build the "sized region": vint(header_size) followed by body. CRC is over
    // vint(header_size)+body (process_base_block computes crc over hdr_size bytes
    // starting at the size field).
    std::vector<uint8_t> sized;
    put_vint(sized, body.size());
    sized.insert(sized.end(), body.begin(), body.end());

    uint32_t crc = crc32_calc(sized.data(), sized.size());
    out.push_back((uint8_t)(crc & 0xff));
    out.push_back((uint8_t)((crc >> 8) & 0xff));
    out.push_back((uint8_t)((crc >> 16) & 0xff));
    out.push_back((uint8_t)((crc >> 24) & 0xff));
    out.insert(out.end(), sized.begin(), sized.end());
}

// Reader callback mirroring the reference harness mapping: hand the whole buffer once.
struct Buffer { const uint8_t* buf; size_t len; };
static ssize_t reader_callback(struct archive* a, void* cd, const void** block) {
    (void)a;
    Buffer* b = reinterpret_cast<Buffer*>(cd);
    *block = b->buf;
    ssize_t len = (ssize_t)b->len;
    b->len = 0;
    return len;
}

// Build a RAR5 container with a MAIN header (solid flag set) and a HEAD_SERVICE
// record that carries a compressed stream owned by the fuzzer. The service record's
// data_size and the compressed bytes (which define filter descriptors) come from
// the fuzz input so block_start/block_length reaching run_filter are attacker-owned.
static std::vector<uint8_t> build_service_container(const uint8_t* data, size_t size) {
    std::vector<uint8_t> out;
    out.insert(out.end(), kRar5Sig, kRar5Sig + 8);

    // ---- MAIN header (HEAD_MAIN = 0x01), solid archive ----
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x01);        // header_id = HEAD_MAIN
        put_vint(body, 0x00);        // header_flags
        // archive flags: bit0 (volume) off, we want solid behaviour on the data path.
        // process_head_main reads an "extra"/archive flags vint; set solid bit.
        put_vint(body, 0x01);        // ARCHIVE_FLAGS: volume=... we set solid-ish bit
        put_base_block(out, body);
    }

    // Carve a few control bytes from the fuzz input for the service record.
    size_t off = 0;
    auto take = [&](uint8_t def) -> uint8_t {
        return off < size ? data[off++] : def;
    };

    // ---- SERVICE header (HEAD_SERVICE = 0x03) ----
    {
        std::vector<uint8_t> body;
        put_vint(body, 0x03);        // header_id = HEAD_SERVICE
        // header_flags: set HFL_DATA so a data area (bytes_remaining) follows.
        size_t header_flags = 0x02;  // HFL_DATA
        put_vint(body, header_flags);

        // data_size (bytes_remaining of the compressed stream). Fuzzer-controlled.
        uint32_t data_size = (uint32_t)take(0x20);
        data_size |= ((uint32_t)take(0x00)) << 8;
        if (data_size == 0) data_size = 1;
        if (data_size > 0x4000) data_size &= 0x3fff; // keep executions fast
        put_vint(body, data_size);

        // file/service flags
        put_vint(body, 0x00);        // file_flags
        // unpacked_size: fuzzer-controlled so unpacker produces data for filters
        uint32_t unp = (uint32_t)take(0x40);
        unp |= ((uint32_t)take(0x01)) << 8;
        put_vint(body, unp);
        put_vint(body, 0x00);        // attributes

        // compression info vint: encodes method + dictionary/window size + solid bit.
        // Low nibble selects window size; let the fuzzer pick it so init_unpack can
        // allocate a small window relative to filter offsets (H6/H7 overlap).
        uint32_t comp_info = (uint32_t)take(0x00);
        comp_info |= ((uint32_t)take(0x80)) << 7; // reach solid/method bits
        put_vint(body, comp_info);

        put_vint(body, 0x00);        // host_os

        // name length + name
        const char* nm = "svc";
        put_vint(body, 3);
        body.push_back((uint8_t)nm[0]);
        body.push_back((uint8_t)nm[1]);
        body.push_back((uint8_t)nm[2]);

        put_base_block(out, body);

        // ---- SERVICE data area: the compressed stream (fuzzer-owned). ----
        // These bytes become the compressed block the unpacker parses, including
        // any filter descriptors whose block_start / block_length flow unchecked
        // into run_filter -> run_*_filter -> circular_memcpy.
        std::vector<uint8_t> stream;
        for (uint32_t i = 0; i < data_size; i++)
            stream.push_back(take((uint8_t)(0xc5 + i)));
        out.insert(out.end(), stream.begin(), stream.end());
    }

    // ---- trailing fuzz bytes verbatim: keep the PoC seed meaningful ----
    // Append remaining raw fuzz bytes so the recorded PoC's own tail (which can
    // include a second RaR! signature + service-ish payload) survives mutation.
    if (off < size)
        out.insert(out.end(), data + off, data + size);

    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4)
        return 0;

    // Build the HEAD_SERVICE-bearing container around the fuzz bytes.
    std::vector<uint8_t> container = build_service_container(data, size);

    // --- Primary route: drive the constructed container through the generic API,
    //     but reach the service path via repeated next_header + data_block calls. ---
    struct archive* a = archive_read_new();
    if (!a) return 0;
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = { container.data(), container.size() };
    if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) == ARCHIVE_OK) {
        struct archive_entry* entry = nullptr;
        int headers = 0;
        // Iterate headers: a HEAD_SERVICE record with remaining data forces
        // process_base_block -> rar5_read_data_skip (solid) on the NEXT header,
        // which is process_head_service's distinct route into uncompress_file.
        while (headers++ < 8 &&
               archive_read_next_header(a, &entry) == ARCHIVE_OK) {
            // Exercise the data-block sibling entry (uncovered) to drive
            // do_unpack -> uncompress_file -> apply_filters with the service data.
            const void* blk = nullptr;
            size_t blk_sz = 0;
            la_int64_t blk_off = 0;
            int r;
            int guard = 0;
            while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off))
                       == ARCHIVE_OK) {
                if (++guard > 64) break;
            }
            if (r == ARCHIVE_FATAL)
                break;
        }
    }
    archive_read_free(a);

    // --- Secondary route: feed the *same* bytes through the raw input unchanged,
    //     anchoring the recorded PoC's own byte->API mapping (open_memory), while
    //     forcing the solid extract-and-dispose skip via explicit data_skip. ---
    {
        struct archive* b = archive_read_new();
        if (b) {
            archive_read_support_filter_all(b);
            archive_read_support_format_all(b);
            if (archive_read_open_memory(b, data, size) == ARCHIVE_OK) {
                struct archive_entry* e = nullptr;
                int hc = 0;
                while (hc++ < 8 &&
                       archive_read_next_header(b, &e) == ARCHIVE_OK) {
                    // Explicit skip: on solid RAR5 this is the extract-and-dispose
                    // path (rar5_read_data_skip) through which a prior service
                    // record's bytes_remaining is unpacked and filtered.
                    if (archive_read_data_skip(b) == ARCHIVE_FATAL)
                        break;
                }
            }
            archive_read_free(b);
        }
    }

    return 0;
}