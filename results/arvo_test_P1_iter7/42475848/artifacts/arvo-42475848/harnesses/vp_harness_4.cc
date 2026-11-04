#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// Public entry points declared in archive.h used here:
//   archive_read_new, archive_read_support_filter_all,
//   archive_read_support_format_rar5, archive_read_open_memory,
//   archive_read_next_header, archive_read_data, archive_read_free.

// RAR5 signature: "Rar!\x1A\x07\x01\x00"
static const uint8_t RAR5_MAGIC[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00
};

// Append a RAR variable-length integer (7 bits per byte, little-endian,
// high bit = continuation).
static void append_varint(std::vector<uint8_t>& out, uint64_t v) {
    for (;;) {
        uint8_t b = (uint8_t)(v & 0x7F);
        v >>= 7;
        if (v) {
            out.push_back(b | 0x80);
        } else {
            out.push_back(b);
            break;
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need a few bytes to steer the crafted header; the rest is payload
    // that the fuzzer owns and can mutate freely.
    if (size < 8)
        return 0;

    // Carve the controlling fields explicitly from the fuzz input.
    //
    // process_base_block():
    //   - reads a u32 header CRC
    //   - reads a varint raw_hdr_size   (sanity-capped at 2MB)
    //   - hdr_size = raw_hdr_size + hdr_size_len
    //   - read_ahead(a, hdr_size, &p)   -- may return fewer bytes if truncated
    //   - crc32(0, p, (int) hdr_size)   <-- over-read if p is shorter than hdr_size
    //
    // We let the fuzzer own:
    //   * the declared header CRC (so it can also hit the CRC-match branch)
    //   * the declared header-size varint (the value whose trust we attack)
    //   * the actual trailing payload length (truncation).
    //
    // Give libFuzzer the FULL range of the header-size varint: do not clamp it
    // to something the file actually contains -- the whole point is the mismatch
    // between declared hdr_size and available bytes.

    // First 4 bytes -> declared header CRC32 (little-endian, stored verbatim).
    uint32_t declared_crc =
        (uint32_t)data[0]        |
        ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16)|
        ((uint32_t)data[3] << 24);

    // Next 3 bytes -> a 21-bit header-size value. Keep it within the 2MB sanity
    // window most of the time so read_ahead/crc32 actually run, but occasionally
    // let it exceed 2MB (rejected branch) so both sides of the cap get exercised.
    uint32_t hdr_size_field =
        (uint32_t)data[4]        |
        ((uint32_t)data[5] << 8) |
        ((uint32_t)data[6] << 16);

    // data[7] selects a mode bit: whether to push the declared size just under,
    // right at, or above the 2MB cap, and how much real payload to keep.
    uint8_t mode = data[7];

    // Map hdr_size_field into a value near the interesting boundary (~2MB).
    // Base it around the cap so truncation vs. declared size is extreme.
    uint64_t declared_hdr_size;
    switch (mode & 0x3) {
        case 0:
            // Just below the 2MB cap: read_ahead will try to grab ~2MB but the
            // file is truncated, so crc32 reads past the real buffer end.
            declared_hdr_size = (2u * 1024u * 1024u) - 1u - (hdr_size_field & 0xFFFF);
            break;
        case 1:
            // Right at / over the cap -> exercises the "too large" rejection.
            declared_hdr_size = (2u * 1024u * 1024u) + (hdr_size_field & 0xFF);
            break;
        case 2:
            // Mid-range large value.
            declared_hdr_size = (uint64_t)hdr_size_field << 2;
            break;
        default:
            // Small-ish, derived straight from the field.
            declared_hdr_size = hdr_size_field;
            break;
    }

    // Build the in-memory RAR5 archive.
    std::vector<uint8_t> buf;
    buf.reserve(size + 64);

    // 1) Signature.
    buf.insert(buf.end(), RAR5_MAGIC, RAR5_MAGIC + sizeof(RAR5_MAGIC));

    // 2) Base block begins here: a u32 header CRC (read_u32 reads 4 bytes LE).
    buf.push_back((uint8_t)(declared_crc & 0xFF));
    buf.push_back((uint8_t)((declared_crc >> 8) & 0xFF));
    buf.push_back((uint8_t)((declared_crc >> 16) & 0xFF));
    buf.push_back((uint8_t)((declared_crc >> 24) & 0xFF));

    // 3) The header-size varint. This is the field whose trust process_base_block
    //    violates: hdr_size = raw_hdr_size + hdr_size_len, then read_ahead +
    //    crc32((int) hdr_size). We deliberately declare a large value.
    append_varint(buf, declared_hdr_size);

    // 4) Append the remaining fuzz bytes as the (deliberately short) header body.
    //    Because declared_hdr_size is typically far larger than what we append,
    //    read_ahead cannot satisfy it from this truncated file -- which is the
    //    sibling condition: the CRC region is assumed to lie within the available
    //    buffer, but it does not.
    //
    //    'mode >> 2' chooses how much of the remaining payload to keep, letting
    //    the fuzzer vary the amount of real data behind the big declared size.
    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    size_t keep;
    switch ((mode >> 2) & 0x3) {
        case 0: keep = 0; break;                       // fully truncated body
        case 1: keep = payload_len / 4; break;         // a little data
        case 2: keep = payload_len / 2; break;         // half
        default: keep = payload_len; break;            // all of it
    }
    if (keep > payload_len)
        keep = payload_len;

    buf.insert(buf.end(), payload, payload + keep);

    // Drive it through the RAR5 header-parsing path via the in-memory API.
    struct archive *a = archive_read_new();
    if (a == nullptr)
        return 0;

    archive_read_support_filter_all(a);
    // Restrict to RAR5 so the dialect we built is what gets taken, and so the
    // signature/base-block path (process_base_block -> crc32) is driven directly.
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, buf.data(), buf.size()) == ARCHIVE_OK) {
        struct archive_entry *entry = nullptr;
        // This is the key call for H4: header parsing invokes process_base_block,
        // which computes crc32(0, p, (int) hdr_size) over the read_ahead buffer.
        int r = archive_read_next_header(a, &entry);

        // If we somehow parsed a valid header, also exercise the data path so the
        // same bytes get driven deeper on the fixed build (where no crash occurs).
        if (r == ARCHIVE_OK) {
            std::vector<uint8_t> sink(4096, 0);
            while (archive_read_data(a, sink.data(), sink.size()) > 0) {
                /* consume */
            }
            // Advance to subsequent headers to keep re-entering process_base_block.
            while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
                while (archive_read_data(a, sink.data(), sink.size()) > 0)
                    ;
            }
        }
    }

    archive_read_free(a);
    return 0;
}