#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H4: circular_memcpy destination-overflow route.
//
// Root cause: run_filter allocates filtered_buf = malloc(flt->block_length)
// and circular_memcpy copies [start,end) = block_length bytes wrapped around
// window_mask. If the src span (window range) and dst length (block_length)
// desynchronize, the copy overruns either source window or destination buffer.
//
// New route into the region: we do NOT use the reference harness's
// archive_read_data() loop. Instead we:
//   - open the archive via archive_read_open_memory() (distinct input API),
//   - drive decompression via archive_read_data_block() (distinct public
//     entry into rar5_read_data / the uncompress->apply_filters->run_filter
//     chain), and
//   - interleave archive_read_data_skip() which forces the solid-archive
//     skip path (rar5_read_data_skip -> rar5_read_data -> uncompress_file).
//
// We splice fuzz bytes verbatim so the PoC remains a valid seed: the whole
// (data,size) buffer is handed to archive_read_open_memory unchanged, exactly
// the bytes-to-API mapping the reference harness uses (buffer, no re-encode).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    struct archive *a = archive_read_new();
    if (a == NULL)
        return 0;

    // Register formats/filters. Explicitly enable rar5 as well as the
    // generic set so we start inside the right dialect.
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    archive_read_support_format_rar5(a);

    // Distinct input route: in-memory open (not the custom reader callback).
    if (archive_read_open_memory(a, const_cast<uint8_t *>(data), size) !=
        ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = NULL;
    int header_count = 0;

    // Walk headers. For each file/service entry drive the decompression
    // through archive_read_data_block (a different public data path than
    // archive_read_data) so the uncompress/apply_filters/run_filter chain is
    // reached along a route the accepted harnesses do not take.
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++header_count > 4096)
            break;

        // Route A: block-based extraction. This exercises
        // archive_read_data_block -> rar5_read_data -> do_unpack ->
        // uncompress_file -> do_uncompress_file -> apply_filters ->
        // run_filter -> run_e8e9_filter/run_delta_filter/run_arm_filter
        // -> circular_memcpy.
        const void *buff;
        size_t blk;
        int64_t off;
        int r;
        int guard = 0;
        while ((r = archive_read_data_block(a, &buff, &blk, &off)) ==
               ARCHIVE_OK) {
            if (++guard > 100000)
                break;
        }
        if (r == ARCHIVE_FATAL)
            break;

        // Route B: force the solid-archive skip path for whatever data
        // remains. In solid archives rar5_read_data_skip re-enters the full
        // uncompress chain to rebuild the window state, which is exactly
        // where the filter range vs window-size assumption is made.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
    return 0;
}