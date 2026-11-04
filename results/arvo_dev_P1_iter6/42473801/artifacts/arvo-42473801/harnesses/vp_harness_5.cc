#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H5 harness: apply_filters route. We open a NEW route into the rar5 filter
// region by using the in-memory open API (archive_read_open_memory) combined
// with archive_read_data_block + an explicit per-header archive_read_data_skip
// sequence. This differs from the reference harness, which uses a custom
// reader callback and archive_read_data. The skip-based driving steers solid
// archives into the rar5_read_data_skip -> uncompress_file -> apply_filters
// -> run_filter chain (including the process_head_service skip path), where the
// unchecked block_start/block_length filter range reaches circular_memcpy.
//
// We build a RAR5-flavoured container in the harness so the fuzzer starts
// inside the right dialect, and splice fuzz bytes into the filter descriptor
// fields instead of clamping them. We also feed the raw fuzz bytes through as a
// second archive object so mutations of the recorded PoC remain valid seeds.

static const uint8_t kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

// Drive one archive object entirely to completion, using a skip-heavy loop so
// solid-archive service/file headers are extracted-and-disposed (exercising
// rar5_read_data_skip and, through it, apply_filters) rather than just read.
static void drive_skip_path(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    if (!a)
        return;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    // In-memory open API: a public entry point the reference harness does not
    // use (it uses a reader callback instead).
    if (archive_read_open_memory(a, buf, len) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    struct archive_entry *entry;
    int headers = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++headers > 64)
            break;
        // Explicitly skip each entry's data. In a solid RAR5 archive this
        // forces rar5_read_data_skip to EXTRACT the data (not jump over it),
        // running do_uncompress_file -> apply_filters -> run_filter.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
}

// Drive one archive object with archive_read_data_block (a distinct public
// entry point / read mode) so that filter application happens during the
// block-pull path too.
static void drive_block_path(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    if (!a)
        return;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    if (archive_read_open_memory(a, buf, len) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    struct archive_entry *entry;
    int headers = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++headers > 64)
            break;
        const void *block;
        size_t block_size;
        la_int64_t offset;
        int blocks = 0;
        for (;;) {
            int r = archive_read_data_block(a, &block, &block_size, &offset);
            if (r != ARCHIVE_OK)
                break;
            if (++blocks > 4096)
                break;
        }
    }

    archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // 1) Drive the raw fuzz bytes directly through the skip path. The recorded
    //    PoC is already a RAR5 solid archive, so mutations of it stay valid and
    //    reach apply_filters via the service/skip route.
    drive_skip_path(data, size);

    // 2) Also drive the raw bytes through the block-pull read mode, a different
    //    public read entry point into the same region.
    drive_block_path(data, size);

    // 3) Build a PoC-shaped RAR5 container prefixed with the signature, and
    //    splice the fuzz bytes into the body so the fuzzer starts inside the
    //    RAR5 dialect even if its mutation stripped the magic. Filter
    //    descriptor fields (block_start / block_length, which the root cause
    //    says are unchecked) live inside the compressed body, which is exactly
    //    the fuzz-controlled region here -- we do NOT clamp them.
    {
        std::vector<uint8_t> container;
        container.reserve(sizeof(kRar5Magic) + size);
        container.insert(container.end(), kRar5Magic,
                         kRar5Magic + sizeof(kRar5Magic));
        container.insert(container.end(), data, data + size);

        drive_skip_path(container.data(), container.size());
    }

    // 4) Build a variant where we take a few leading fuzz bytes as explicit
    //    control values and overwrite bytes deeper in the spliced body, so the
    //    fuzzer can steer the filter descriptor region independently of the
    //    header. All taken straight from the input, unclamped.
    if (size >= 8) {
        std::vector<uint8_t> container;
        container.reserve(sizeof(kRar5Magic) + size);
        container.insert(container.end(), kRar5Magic,
                         kRar5Magic + sizeof(kRar5Magic));
        container.insert(container.end(), data, data + size);

        // Overwrite a window near the tail with fuzz-derived bytes; this is
        // where RAR5 filter descriptors tend to land in the PoC, giving the
        // mutator a direct handle on block_start/block_length without us
        // bounding them.
        size_t base = sizeof(kRar5Magic) + (size / 2);
        for (size_t i = 0; i + base < container.size() && i < 16; i++) {
            container[base + i] = data[i];
        }

        drive_block_path(container.data(), container.size());
    }

    return 0;
}