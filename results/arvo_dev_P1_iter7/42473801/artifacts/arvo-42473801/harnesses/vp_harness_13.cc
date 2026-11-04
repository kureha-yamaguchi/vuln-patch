#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H1: run_delta_filter sibling route.
//
// Root cause: run_filter dispatches on flt->type and the DELTA / ARM / E8E9
// branches all read from window_buf using solid_offset + block_start ..
// + block_start + block_length with no clamp against the amount of data the
// window actually holds. The recorded PoC drives the E8E9 branch; this harness
// aims the same unchecked-range assumption at the FILTER_DELTA branch.
//
// Route differences from the accepted set:
//   * registers ONLY the rar5 format (no archive_read_support_format_all),
//     which also avoids the duplicate-registration SEGV@get_context path.
//   * drives data through archive_read_data_skip explicitly (a public entry
//     point into rar5_read_data_skip -> the solid skip/extract path) BEFORE
//     touching the normal read-data loop, giving the fuzzer a distinct order
//     of public calls into the region.
//
// The fuzzer's seed PoC is a RAR5 stream, so we keep the exact bytes-to-API
// mapping (pass (data,size) straight to archive_read_open_memory). We only
// prepend a minimal RAR5 signature when the input does not already start with
// one, so mutated inputs keep landing inside the rar5 dialect; when the input
// already looks like a RAR5 file (as the seed does) we pass it through verbatim.

static const uint8_t RAR5_MAGIC[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Build the stream fed to the library. Keep the PoC's mapping intact:
    // if the input already carries the RAR5 signature, pass it through so the
    // seed reaches the parser unchanged; otherwise splice the signature in
    // front so mutated inputs stay in the rar5 dialect and the fuzzer starts
    // inside the right format instead of discovering it.
    const uint8_t *stream = data;
    size_t stream_len = size;

    uint8_t *crafted = nullptr;
    if (memcmp(data, RAR5_MAGIC, sizeof(RAR5_MAGIC)) != 0) {
        crafted = (uint8_t *)malloc(sizeof(RAR5_MAGIC) + size);
        if (!crafted)
            return 0;
        memcpy(crafted, RAR5_MAGIC, sizeof(RAR5_MAGIC));
        memcpy(crafted + sizeof(RAR5_MAGIC), data, size);
        stream = crafted;
        stream_len = sizeof(RAR5_MAGIC) + size;
    }

    struct archive *a = archive_read_new();
    if (!a) {
        free(crafted);
        return 0;
    }

    // Register ONLY rar5. No support_format_all -> no duplicate registration,
    // so we avoid the unrelated get_context NULL deref on the cleanup path and
    // keep execution focused on the rar5 filter machinery.
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, stream, stream_len) != ARCHIVE_OK) {
        archive_read_free(a);
        free(crafted);
        return 0;
    }

    struct archive_entry *entry = nullptr;
    int headers = 0;

    // Drive the solid skip/extract path explicitly via archive_read_data_skip,
    // then the normal read-data loop. For a solid archive, rar5_read_data_skip
    // extracts-and-discards each block, running apply_filters -> run_filter ->
    // run_delta_filter over the file-controlled block_start / block_length.
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++headers > 64)
            break;

        // First route into the region: the skip path (solid archives extract
        // here). This reaches rar5_read_data_skip -> rar5_read_data ->
        // do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters
        // -> run_filter (DELTA/ARM/E8E9 branches).
        int sret = archive_read_data_skip(a);
        if (sret == ARCHIVE_FATAL)
            break;

        // Second route: the regular data read loop (non-solid files extract
        // here). Also lands in run_filter via do_unpack.
        char buf[8192];
        ssize_t r;
        int iters = 0;
        while ((r = archive_read_data(a, buf, sizeof(buf))) > 0) {
            if (++iters > 4096)
                break;
        }
        if (r == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
    free(crafted);
    return 0;
}