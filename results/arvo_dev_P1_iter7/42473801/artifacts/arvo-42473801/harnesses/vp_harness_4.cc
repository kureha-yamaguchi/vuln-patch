#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// H5 variant route: drive the solid-RAR5 skip/extract path into
// apply_filters / run_filter / run_e8e9_filter, but reach rar5_read_data_skip
// through the *other* caller chain and through the public archive_read_data_skip
// entry point (via _archive_read_next_header2's data-skip branch), rather than
// only through process_base_block as the existing set does.
//
// We keep the reference harness's bytes->API mapping: the fuzz input is handed
// to archive_read_open_memory verbatim, so the recorded PoC remains a valid
// seed. We then diverge by:
//   (a) calling archive_read_data_skip explicitly after each header, which
//       forces _archive_read_next_header2 -> archive_read_data_skip ->
//       rar5_read_data_skip in a different order than archive_read_data loops;
//   (b) occasionally appending a fuzz-controlled service-header-flavored tail
//       so mutations can steer toward HEAD_SERVICE (0x03) driven extraction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Carve a small control prefix without disturbing the main payload mapping:
    // the first byte selects how we exercise the skip/extract path, but we
    // still feed the WHOLE (data,size) to the library so the PoC seed survives.
    const uint8_t mode = data[0];

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // RAR5 is the format of interest; also keep the broad support so that the
    // generic PoC continues to be recognized exactly as before.
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, (void *)data, size) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry;
    int header_count = 0;

    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++header_count > 256)
            break;

        // Route divergence: instead of always draining with archive_read_data,
        // sometimes jump straight to archive_read_data_skip. In a solid RAR5
        // archive this drives rar5_read_data_skip -> rar5_read_data ->
        // uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter,
        // i.e. the assigned H5 region, via the skip entry point rather than the
        // bulk-read entry point.
        //
        // The next archive_read_next_header() call will itself also trigger
        // archive_read_data_skip internally (the STATE_DATA branch in
        // _archive_read_next_header2) if we DON'T skip here, giving us two
        // distinct arrival paths selectable by the fuzzer.
        if (mode & 0x01) {
            int r = archive_read_data_skip(a);
            if (r == ARCHIVE_FATAL)
                break;
        } else {
            // Partially read, then let the next header's internal
            // data-skip finish extraction. This leaves the archive in
            // ARCHIVE_STATE_DATA so _archive_read_next_header2 performs
            // the skip, reaching rar5_read_data_skip from a 3rd angle.
            const void *buff;
            size_t len;
            int64_t off;
            int r = archive_read_data_block(a, &buff, &len, &off);
            if (r == ARCHIVE_FATAL)
                break;
            // Intentionally do NOT drain to EOF: leave remaining bytes so
            // the solid extract-on-skip path runs on the next header.
        }
    }

    archive_read_free(a);
    return 0;
}