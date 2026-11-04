#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H3: run_filter.
//
// Root cause: run_filter() mallocs filtered_buf of size flt->block_length and
// then passes flt->block_start / flt->block_length straight to the per-type
// filter routines (run_e8e9_filter, run_delta_filter, run_arm_filter) without
// ever bounding those values against the actual amount of data decoded into
// window_buf (write_ptr) or the window size. circular_memcpy then reads past
// the end of the window buffer.
//
// This harness opens a NEW ROUTE into that region, distinct from the generic
// reference harness and the sibling harnesses:
//   - it drives the solid-archive extract-on-skip path by calling
//     archive_read_next_header2() (a different public entry point than the
//     reference harness's archive_read_next_header) with an explicitly-managed
//     archive_entry we allocate / clear / free ourselves, exercising
//     archive_entry_clear / archive_entry_new / archive_entry_free in the path;
//   - it uses the archive_read_data_block() public API (not archive_read_data)
//     to pull decoded data, which reaches use_data/do_unpack along a sibling
//     read-data route;
//   - it calls archive_read_data_skip() explicitly between headers to force the
//     solid skip-mode re-entry (rar5_read_data_skip -> rar5_read_data ->
//     do_uncompress_file -> apply_filters -> run_filter) for EVERY entry, not
//     just when the reader implicitly skips leftover data.
//
// The fuzz bytes are passed to archive_read_open_memory verbatim (same
// bytes-to-API mapping as the reference harness: the whole buffer is the
// archive image, no length prefix, no re-encoding), so the recorded PoC remains
// a valid seed and libFuzzer mutations vary block_start / block_length inside
// the RAR5 filter definitions directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    struct archive *a = archive_read_new();
    if (a == NULL)
        return 0;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    // Feed the fuzz bytes verbatim as the archive image.
    if (archive_read_open_memory(a, data, size) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    // Our own entry object, driven through the archive_read_next_header2
    // public entry point (distinct from the reference harness's _header).
    struct archive_entry *entry = archive_entry_new();
    if (entry == NULL) {
        archive_read_free(a);
        return 0;
    }

    int header_count = 0;
    for (;;) {
        archive_entry_clear(entry);

        int hr = archive_read_next_header2(a, entry);
        if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
            break;

        // Pull decoded data via archive_read_data_block (sibling read-data
        // route versus archive_read_data). This drives do_unpack ->
        // uncompress_file -> do_uncompress_file -> apply_filters -> run_filter
        // for the current entry's data stream.
        const void *buff;
        size_t blk;
        int64_t off;
        int dr;
        int guard = 0;
        while ((dr = archive_read_data_block(a, &buff, &blk, &off)) == ARCHIVE_OK) {
            if (++guard > 4096)
                break;
        }
        if (dr == ARCHIVE_FATAL)
            break;

        // Explicitly skip remaining data for this entry. In a solid RAR5
        // archive this forces the extract-on-skip path (rar5_read_data_skip
        // -> rar5_read_data -> do_uncompress_file -> apply_filters ->
        // run_filter -> circular_memcpy), reaching the H3 site even when no
        // data was consumed above.
        int sk = archive_read_data_skip(a);
        if (sk == ARCHIVE_FATAL || sk == ARCHIVE_EOF)
            break;

        if (++header_count > 4096)
            break;
    }

    archive_entry_free(entry);
    archive_read_free(a);
    return 0;
}