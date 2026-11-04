// H6 variant: drive rar5_read_data through the EXTRACTION (non-skip) path.
//
// The accepted set reaches the filter-copy region through the solid-archive
// SKIP path (rar5_read_data_skip -> rar5_read_data), which is what the recorded
// PoC triggers. This harness opens a DIFFERENT public route into the same
// region: it uses archive_read_format_rar5 explicitly and drives
// archive_read_data_block (a public entry point NOT in the accepted list) to
// force do_unpack -> uncompress_file -> apply_filters -> run_filter ->
// run_e8e9_filter against a freshly-initialised window, i.e. the non-solid /
// direct-extract dialect where the same unchecked block_start/block_length
// filter range is applied.
//
// We also keep the generic read path first (so the anchored PoC still reaches
// its site on the vulnerable build), but the NEW route is the explicit
// per-block extraction loop driven by archive_read_data_block.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    // --- Route A: explicit rar5 format selection + block-level extraction ---
    //
    // This is the new route: rather than archive_read_support_format_all +
    // archive_read_data (the generic path used by the accepted harnesses), we
    // select the RAR5 reader explicitly and drive archive_read_data_block,
    // which pulls full decompressed blocks out of do_unpack -> uncompress_file
    // -> apply_filters and therefore executes the filter copy against the
    // extracting (non-skip) code path.
    {
        struct archive *a = archive_read_new();
        if (a) {
            // Select RAR5 specifically; fall back to "all formats" only if the
            // dedicated registration is unavailable at link time is not an
            // option here (we only call declared public API), so use the
            // documented rar5 registrar.
            archive_read_support_filter_all(a);
            archive_read_support_format_rar5(a);

            if (archive_read_open_memory(a, (void *)data, size) == ARCHIVE_OK) {
                struct archive_entry *entry = nullptr;
                int hdr;
                int headers = 0;
                while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
                    if (++headers > 8)
                        break;

                    // Drive the EXTRACTION path explicitly via the public
                    // block reader. This forces decompression (do_unpack) of
                    // the current entry's data stream, running any filter
                    // descriptors it defines through run_filter /
                    // run_e8e9_filter against a freshly initialised window.
                    const void *buff = nullptr;
                    size_t blk = 0;
                    la_int64_t off = 0;
                    int blocks = 0;
                    int r;
                    while ((r = archive_read_data_block(a, &buff, &blk, &off))
                               == ARCHIVE_OK) {
                        if (++blocks > 4096)
                            break;
                    }
                    if (r == ARCHIVE_FATAL)
                        break;
                }
            }
            archive_read_free(a);
        }
    }

    // --- Route B: anchor. Keep the PoC's bytes-to-API mapping intact so the
    // seed still reaches the filter region through the generic reader. On the
    // fixed build this simply exercises the region a second way; on the
    // vulnerable build the earlier route already did real work before any
    // crash site in this block.
    {
        struct archive *a = archive_read_new();
        if (a) {
            archive_read_support_filter_all(a);
            archive_read_support_format_all(a);

            if (archive_read_open_memory(a, (void *)data, size) == ARCHIVE_OK) {
                struct archive_entry *entry = nullptr;
                int hdr;
                int headers = 0;
                uint8_t sink[4096];
                while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
                    if (++headers > 8)
                        break;
                    ssize_t rd;
                    int iters = 0;
                    while ((rd = archive_read_data(a, sink, sizeof(sink))) > 0) {
                        if (++iters > 4096)
                            break;
                    }
                    if (rd == ARCHIVE_FATAL)
                        break;
                }
            }
            archive_read_free(a);
        }
    }

    return 0;
}