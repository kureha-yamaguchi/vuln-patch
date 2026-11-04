#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// New route into run_e8e9_filter / circular_memcpy:
//   - rar5-only format support (not _all)
//   - archive_read_next_header2 with caller-owned archive_entry
//   - drive extracted data through archive_read_data_block (block API),
//     distinct from the archive_read_data path the anchor harness used
//   - the second next_header2 triggers rar5_read_data_skip on the still-
//     unconsumed first (solid) file, which extracts the block and invokes
//     apply_filters -> run_filter -> run_e8e9_filter(extended=0) for a
//     FILTER_E8 descriptor whose block_start/block_length come from fuzz bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC mapping intact: when the input already looks like a RAR5
    // archive (begins with "Rar!"), feed it verbatim so the recorded seed and
    // its mutations stay valid. Otherwise, wrap the fuzz bytes in a minimal
    // RAR5 solid scaffold so the fuzzer starts inside the right dialect.

    static const uint8_t rar5_magic[8] =
        { 0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00 };

    const uint8_t *input = data;
    size_t input_len = size;

    uint8_t *crafted = nullptr;

    bool looks_rar5 = (size >= 8 && memcmp(data, rar5_magic, 8) == 0);

    if (!looks_rar5) {
        // Build: [rar5 magic][fuzz payload]. The payload carries the header
        // blocks and the compressed stream with the filter descriptor; the
        // library parses the var-ints (block_start/block_length etc.) out of
        // the fuzz-controlled bytes. We do NOT clamp any of those fields.
        if (size < 1) return 0;
        crafted = (uint8_t *)malloc(8 + size);
        if (!crafted) return 0;
        memcpy(crafted, rar5_magic, 8);
        memcpy(crafted + 8, data, size);
        input = crafted;
        input_len = 8 + size;
    }

    struct archive *a = archive_read_new();
    if (!a) {
        free(crafted);
        return 0;
    }

    // Scope to rar5 only -- a distinct format-registration route from the
    // _all / generic harnesses.
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, (void *)input, input_len) != ARCHIVE_OK) {
        archive_read_free(a);
        free(crafted);
        return 0;
    }

    // Caller-owned entry driven through next_header2 -- a different public
    // entry pairing than archive_read_next_header(a, &entry).
    struct archive_entry *entry = archive_entry_new();
    if (!entry) {
        archive_read_free(a);
        free(crafted);
        return 0;
    }

    int header_count = 0;
    while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
        // Deliberately drive SOME headers via the block API and some by
        // leaving data unconsumed. Leaving the first solid file's data
        // unconsumed forces rar5_read_data_skip -> extract -> apply_filters
        // on the next next_header2 call, which is the route to
        // run_e8e9_filter for the FILTER_E8 descriptor.
        if ((header_count & 1) == 0) {
            // Consume via the block API for even-indexed entries, exercising
            // archive_read_data_block -> do_unpack -> uncompress_file ->
            // apply_filters directly (non-skip filter path).
            const void *buff;
            size_t blen;
            la_int64_t boff;
            int r;
            int guard = 0;
            while ((r = archive_read_data_block(a, &buff, &blen, &boff))
                       == ARCHIVE_OK) {
                if (++guard > 4096) break;
            }
            if (r == ARCHIVE_FATAL)
                break;
        }
        // For odd-indexed entries: leave data unconsumed -> next header
        // triggers the solid-skip extract path (rar5_read_data_skip).

        if (++header_count > 64)
            break;
    }

    archive_entry_free(entry);
    archive_read_free(a);
    free(crafted);
    return 0;
}