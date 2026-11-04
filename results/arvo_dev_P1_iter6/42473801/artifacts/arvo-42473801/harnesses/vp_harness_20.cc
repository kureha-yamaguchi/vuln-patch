#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H4: reach apply_filters -> run_filter with a filter whose block_length is
// attacker-controlled relative to the available window contents.
//
// New route vs. the accepted set: this harness drives the RAR5 solid
// read_data_skip/extract path using archive_read_open_memory (not the
// reader_callback) and consumes produced data through archive_read_data_block
// (the public block API), plus archive_read_header_position as an oracle,
// none of which the existing harnesses use as the primary driver into
// run_filter.
//
// We anchor on the recorded PoC's dialect: a RAR5 container ("Rar!\x1a\x07\x01\x00"
// signature) with a solid main header, so that mutations keep landing in the
// rar5 filter machinery, while leaving the filter descriptor's block_length /
// block_start var-ints entirely to the fuzzer (we do not clamp them).

static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8)
        return 0;

    // Build the variant container in-harness: force the RAR5 signature so the
    // library takes the rar5 branch immediately, then splice the fuzz bytes in
    // as the remaining stream (header+compressed data+filter descriptors).
    //
    // If the fuzzer's input already starts with the signature (as the PoC
    // does), we keep its own bytes verbatim so the anchored seed reaches the
    // exact same parsed state. Otherwise we prepend the signature so mutated
    // inputs still enter the rar5 dialect.
    std::vector<uint8_t> buf;
    bool has_sig = (memcmp(data, kRar5Sig, 8) == 0);
    if (has_sig) {
        buf.assign(data, data + size);
    } else {
        buf.reserve(size + 8);
        buf.insert(buf.end(), kRar5Sig, kRar5Sig + 8);
        buf.insert(buf.end(), data, data + size);
    }

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // Restrict to rar5 so the fuzzer spends its budget inside the filter
    // region we care about rather than every format's probe code.
    archive_read_support_filter_all(a);
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, buf.data(), buf.size()) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = NULL;
    int header_count = 0;

    // Walk headers. For a solid archive, the second and subsequent
    // archive_read_next_header calls trigger rar5_read_data_skip on the prior
    // file, which for solid archives EXTRACTS (do_uncompress_file ->
    // apply_filters -> run_filter) rather than just skipping -- this is the
    // path that reaches run_e8e9_filter/circular_memcpy.
    int r;
    while ((r = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
        if (++header_count > 64)
            break;

        // Oracle: header_position must be monotonic non-decreasing across
        // successive headers. A regression that mis-accounts consumed bytes
        // (e.g. a fix that reorders consume vs. filter apply) would violate
        // this invariant without necessarily tripping a sanitizer.
        la_int64_t pos_before = archive_read_header_position(a);

        // Drive produced data through the public block API, which funnels into
        // use_data / do_unpack / uncompress_file -> apply_filters -> run_filter
        // for the current file. This is a distinct public route into the
        // region (archive_read_data_block rather than archive_read_data).
        const void *blk = NULL;
        size_t blk_sz = 0;
        la_int64_t blk_off = 0;
        int dr;
        int guard = 0;
        while ((dr = archive_read_data_block(a, &blk, &blk_sz, &blk_off))
                   == ARCHIVE_OK) {
            // Touch the buffer so the compiler cannot elide the read and so
            // any overread in the produced filtered_buf is realised here.
            if (blk && blk_sz) {
                volatile uint8_t sink = 0;
                sink ^= reinterpret_cast<const uint8_t *>(blk)[0];
                sink ^= reinterpret_cast<const uint8_t *>(blk)[blk_sz - 1];
                (void)sink;
            }
            if (++guard > 4096)
                break;
        }

        la_int64_t pos_after = archive_read_header_position(a);
        if (pos_after < pos_before) {
            fprintf(stderr,
                    "[oracle:hdrpos] header_position regressed: %lld -> %lld\n",
                    (long long)pos_before, (long long)pos_after);
            std::abort();
        }

        if (dr == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
    return 0;
}