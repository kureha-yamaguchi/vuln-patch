#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

// H2: run_arm_filter.
//
// Root cause: run_filter passes flt->block_start / flt->block_length straight
// into the per-filter routines (run_e8e9_filter, run_delta_filter,
// run_arm_filter) without validating them against the actually-decoded window.
// circular_memcpy then reads past the end of the window buffer allocated in
// init_unpack.
//
// This harness drives the SAME public path as the reference target
// (archive_read_open_memory + archive_read_next_header + archive_read_data),
// but mutates the RAR5 input so that the filter descriptor parsed from the
// compressed block selects FILTER_ARM (type 3) with a large block_length,
// steering apply_filters -> run_filter -> run_arm_filter instead of the e8e9
// path the original PoC used.
//
// We do NOT re-encode the PoC: we feed (data, size) to the archive reader the
// same way the reference harness does. The mutation is advisory: the fuzzer's
// own mutations of the seeded PoC are what actually exercise the filter-type
// and block-length fields. We just nudge filter-type bytes in a copy so that
// ARM filters get exercised more readily, while leaving length fields for the
// fuzzer to drive across the whole range (no clamping).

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

// Run the full public read loop over a given buffer.
static void run_archive(const uint8_t *buf, size_t len) {
    struct archive *a = archive_read_new();
    if (!a)
        return;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    Buffer buffer = {buf, len};
    if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
        archive_read_free(a);
        return;
    }

    std::vector<uint8_t> data_buffer(getpagesize(), 0);
    struct archive_entry *entry;
    ssize_t r;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0)
            ;
        if (r == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // --- Anchor pass: feed the input verbatim (keeps the PoC valid). ---
    run_archive(data, size);

    // --- Explore pass: make a copy and bias filter-descriptor-like bytes
    //     toward FILTER_ARM (type == 3). RAR5 filter type is a small value
    //     (0..3). The compressed filter definition encodes the filter type as
    //     a 3-bit field; in practice the byte following certain markers carries
    //     a small type value. We can't precisely locate it without a decoder,
    //     so we scan for bytes that currently hold the e8e9 filter type values
    //     (0x01=E8, 0x02=E8E9 as low nibbles are commonly used in filter type
    //     encodings) and rewrite small type-like nibbles to select ARM (0x03).
    //
    //     This is a best-effort nudge; the fuzzer's mutations of the seeded PoC
    //     do the real work of hitting the ARM branch with an out-of-window
    //     block_length. We deliberately do not touch or clamp any length bytes.
    if (size >= 1 && size <= (1u << 20)) {
        std::vector<uint8_t> mutant(data, data + size);

        // Use the first byte as a selector of which "type slot" to bias,
        // so different mutations explore different placements without us
        // guessing a single fixed offset.
        uint8_t sel = mutant[0];

        // Walk the buffer and, for low-valued bytes that look like a filter
        // type field (0,1,2), occasionally promote them to 3 (FILTER_ARM).
        // The selector perturbs the stride/phase so coverage differs per input.
        size_t stride = (size_t)(sel % 7) + 1;
        size_t phase  = (size_t)(sel % stride);
        for (size_t i = phase; i < mutant.size(); i += stride) {
            uint8_t v = mutant[i];
            // Promote plausible filter-type-carrying low values to ARM(3).
            if ((v & 0x07) <= 2) {
                mutant[i] = (uint8_t)((v & 0xF8) | 0x03);
            }
        }

        run_archive(mutant.data(), mutant.size());
    }

    return 0;
}