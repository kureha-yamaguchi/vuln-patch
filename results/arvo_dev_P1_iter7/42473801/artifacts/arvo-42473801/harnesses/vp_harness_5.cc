#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader backing store.
struct Buffer {
    const uint8_t *buf;
    size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
    (void)a;
    Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
    *block = buffer->buf;
    ssize_t len = (ssize_t)buffer->len;
    buffer->len = 0;
    return len;
}

// This harness anchors on the recorded PoC (a solid RAR5 archive whose skip
// path extracts a prior entry and runs the filter machinery), but opens a NEW
// route into the region:
//
//   - It registers ONLY the rar5 format (never archive_read_support_format_all
//     followed by a second rar5 registration), so it never drives the
//     half-initialised duplicate-registration teardown path.
//   - It drives the parsed state through archive_read_next_header2() with a
//     caller-owned archive_entry (archive_entry_new / archive_entry_free), a
//     distinct public entry into _archive_read_next_header2 that the covered
//     harnesses do not exercise.
//   - It then explores the extraction path via archive_read_data_block()
//     (not just archive_read_data) and archive_read_data_skip() between
//     headers, so the solid-archive skip-mode extraction (rar5_read_data_skip
//     -> rar5_read_data -> uncompress_file -> apply_filters) is exercised
//     along a different call order.
//
// The (data,size) mapping matches the reference harness: the raw bytes are fed
// straight to the reader callback with no length prefix or re-encoding, so the
// recorded PoC remains a valid seed. libFuzzer's mutations of those bytes vary
// the filter descriptor's block_start / block_length and the main.solid flag
// that control the stated assumption in apply_filters.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // Register ONLY rar5 (and all filters). Do not also call
    // archive_read_support_format_all, which would collide with a second rar5
    // registration and trip the unrelated get_context teardown SEGV.
    archive_read_support_filter_all(a);
    if (archive_read_support_format_rar5(a) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    Buffer buffer = {data, size};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL)
            != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    // Caller-owned entry: this drives the archive_read_next_header2 public
    // entry point rather than the single-pointer archive_read_next_header,
    // giving a distinct route into _archive_read_next_header2 which (for a
    // solid archive in ARCHIVE_STATE_DATA) calls archive_read_data_skip ->
    // rar5_read_data_skip -> the filter machinery.
    struct archive_entry *entry = archive_entry_new();
    if (!entry) {
        archive_read_free(a);
        return 0;
    }

    std::vector<uint8_t> sink(4096, 0);

    int header_count = 0;
    while (header_count < 64) {
        int hr = archive_read_next_header2(a, entry);
        if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
            break;
        header_count++;

        // Explore the extraction path two different ways, alternating so the
        // solid-archive skip-mode extraction gets driven through distinct
        // call orders across entries.
        if (header_count & 1) {
            // Route A: block-oriented reads (archive_read_data_block), a
            // public entry not used by the single read_data loop.
            const void *blk = NULL;
            size_t blksz = 0;
            la_int64_t off = 0;
            int r;
            int guard = 0;
            while ((r = archive_read_data_block(a, &blk, &blksz, &off))
                       == ARCHIVE_OK) {
                if (++guard > 4096)
                    break;
            }
            (void)r;
        } else {
            // Route B: buffered reads then an explicit skip of any remainder,
            // which for a solid archive forces rar5_read_data_skip's
            // extract-and-dispose path (apply_filters / run_e8e9_filter).
            la_ssize_t r;
            int guard = 0;
            while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
                if (++guard > 4096)
                    break;
            }
            if (r == ARCHIVE_FATAL)
                break;
            if (archive_read_data_skip(a) == ARCHIVE_FATAL)
                break;
        }
    }

    archive_entry_free(entry);
    archive_read_free(a);
    return 0;
}