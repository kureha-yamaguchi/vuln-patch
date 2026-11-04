#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H5: drive the RAR5 reader toward process_head_service -> rar5_read_data_skip
// -> (solid path) rar5_read_data -> do_uncompress_file -> apply_filters ->
// run_filter -> run_e8e9_filter -> circular_memcpy.
//
// The reference harness drives the generic archive_read_next_header /
// archive_read_data loop. To open a DIFFERENT route into the same region we:
//  - only register the rar5 format (so service-header handling is exercised
//    directly, not masked by format autodetection cost), and
//  - deliberately interleave archive_read_data_skip() between header reads.
//    In solid RAR5 archives a header-to-header skip re-enters the unpack/
//    apply_filters machinery via process_base_block -> rar5_read_data_skip,
//    which is the H5 extract-on-skip path. By issuing explicit skips we drive
//    the service-header data disposal route that the plain data-read loop
//    does not take the same way.
//
// The PoC bytes are passed verbatim to archive_read_open_memory (same
// bytes-to-API mapping as the reference harness: raw buffer, no length
// prefix, no re-encoding), so the recorded seed remains valid.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    struct archive *a = archive_read_new();
    if (a == NULL)
        return 0;

    // Narrow route: only the RAR5 format reader, so service/file header
    // processing for this archive type is reached directly.
    archive_read_support_filter_all(a);
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, data, size) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = NULL;

    // Drive the header loop, but take the SKIP route between headers instead
    // of only reading data. For solid archives this forces rar5_read_data_skip
    // to extract-and-dispose, which re-enters the unpack/apply_filters/
    // run_filter/run_e8e9_filter/circular_memcpy chain via process_head_service
    // and process_base_block -- the H5 path.
    int hdr_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        // Explicitly request a skip of the remaining data for this entry.
        // process_base_block (on the next header read) also skips, but here we
        // force the solid extract-on-skip machinery before any data read.
        int sret = archive_read_data_skip(a);
        if (sret == ARCHIVE_FATAL)
            break;

        // Also exercise the block-level read entry point for coverage of the
        // use_data / do_unpack route without the page-buffer copy semantics.
        const void *blk = NULL;
        size_t blk_sz = 0;
        la_int64_t blk_off = 0;
        int rret;
        while ((rret = archive_read_data_block(a, &blk, &blk_sz, &blk_off))
                   == ARCHIVE_OK)
            ;
        if (rret == ARCHIVE_FATAL)
            break;

        if (++hdr_count > 4096)
            break;
    }

    archive_read_free(a);
    return 0;
}