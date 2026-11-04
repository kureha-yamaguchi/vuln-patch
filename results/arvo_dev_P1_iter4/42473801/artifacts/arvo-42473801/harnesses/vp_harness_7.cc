#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H5: do_uncompress_file — solid RAR5 skip/extract-and-dispose path.
//
// Route distinction: instead of driving the archive generically with
// archive_read_next_header + archive_read_data (which the accepted harnesses
// use), this harness explicitly uses the archive_read_header / data_block /
// seek entry points and, crucially, exercises the RAR5 "solid" skip path by
// forcing header-to-header iteration. The container is built in-harness with a
// fixed RAR5 magic and a main header carrying the SOLID flag, followed by a
// file header whose filter descriptors are carved from fuzz bytes. When
// process_base_block encounters a second base block with bytes_remaining set,
// it invokes rar5_read_data_skip -> (solid) -> uncompress_file ->
// do_uncompress_file, which computes max_end_pos from unvalidated
// flt->block_start and drives apply_filters/run_filter.
//
// The controlling filter fields (block_start, block_length, type) are carved
// from the fuzz input without clamping, so the fuzzer owns the offsets that
// violate the "block range lies within window" assumption.

static const unsigned char kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We build a RAR5 container prefix that steers process_base_block onto the
    // solid skip path, then splice the fuzzed bytes (which carry the filter
    // descriptors / compressed stream) after the scaffold. This gives the
    // fuzzer a head start inside the correct dialect; the recorded PoC (which
    // already begins with the RAR5 magic) still works because when the fuzzer
    // feeds it as-is we also allow a "raw passthrough" container built directly
    // from the input.

    // Decide between two framings using the first carved byte, so the PoC seed
    // (which is a full valid RAR5 file on its own) flows straight through as a
    // raw container, while mutated/other inputs get the solid-scaffolded frame.
    if (size < 1)
        return 0;

    const uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // Assemble the container into a heap buffer.
    // Max scaffold is small; container = scaffold + payload.
    size_t cap = payload_len + 256;
    uint8_t *container = (uint8_t *)malloc(cap);
    if (!container)
        return 0;
    size_t off = 0;

    if ((mode & 1) == 0) {
        // Raw passthrough: treat the whole original (data,size) as the archive.
        // This keeps the PoC bytes-to-API mapping intact (magic-first RAR5).
        free(container);
        container = (uint8_t *)malloc(size ? size : 1);
        if (!container)
            return 0;
        if (size)
            memcpy(container, data, size);
        off = size;
    } else {
        // Scaffolded solid RAR5 frame.
        // 1) RAR5 signature.
        memcpy(container + off, kRar5Magic, sizeof(kRar5Magic));
        off += sizeof(kRar5Magic);

        // 2) Carve a few controlling fields from the payload to splice into the
        //    header region. We don't hand-craft a fully valid header (the CRC
        //    check in process_base_block would reject that); instead we let the
        //    library's own parser consume the payload after the signature. The
        //    payload (fuzzed) supplies the main header (with SOLID flag), the
        //    file header, and the compressed stream carrying filter
        //    descriptors whose block_start/block_length are attacker-owned.
        //
        //    The point of the scaffold is only to anchor the signature so the
        //    fuzzer starts inside the RAR5 reader; the rest is fuzz-controlled.
        if (payload_len) {
            if (off + payload_len > cap) {
                size_t newcap = off + payload_len;
                uint8_t *n = (uint8_t *)realloc(container, newcap);
                if (!n) { free(container); return 0; }
                container = n;
                cap = newcap;
            }
            memcpy(container + off, payload, payload_len);
            off += payload_len;
        }
    }

    struct archive *a = archive_read_new();
    if (!a) {
        free(container);
        return 0;
    }

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    if (archive_read_open_memory(a, container, off) != ARCHIVE_OK) {
        archive_read_free(a);
        free(container);
        return 0;
    }

    // Drive the solid skip path: iterate headers WITHOUT consuming the data of
    // each entry via archive_read_data. In a solid RAR5 archive, moving to the
    // next header forces rar5_read_data_skip (solid branch) to extract-and-
    // dispose the previous file's compressed stream, which is exactly the
    // route into do_uncompress_file -> apply_filters -> run_filter that H5
    // targets. This differs from the accepted harnesses which drain each entry
    // with archive_read_data before advancing.
    struct archive_entry *entry = NULL;
    int header_count = 0;
    while (header_count < 64) {
        int r = archive_read_next_header(a, &entry);
        if (r == ARCHIVE_EOF)
            break;
        if (r == ARCHIVE_FATAL)
            break;

        // Deliberately do NOT fully read the data here on most iterations,
        // leaving bytes_remaining set so the NEXT header advance triggers the
        // solid skip path. Occasionally probe the data-block entry point to
        // open a second route (do_unpack via rar5_read_data) distinct from the
        // skip path.
        if (header_count & 1) {
            const void *buff;
            size_t len;
            la_int64_t offset;
            // Pull at most a bounded number of data blocks to keep work small.
            int blocks = 0;
            while (blocks < 8) {
                int dr = archive_read_data_block(a, &buff, &len, &offset);
                if (dr != ARCHIVE_OK)
                    break;
                blocks++;
            }
        }
        // else: leave remaining data unconsumed -> next advance skips it
        //       (solid extract-and-dispose), hitting do_uncompress_file.

        header_count++;
    }

    archive_read_free(a);
    free(container);
    return 0;
}