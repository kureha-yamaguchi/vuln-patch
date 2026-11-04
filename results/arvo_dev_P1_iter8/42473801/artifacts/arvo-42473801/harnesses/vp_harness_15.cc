#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Build a minimal two-volume RAR5 container in memory so the parser takes
// the multi-volume / split path (merge_block), then splice fuzz bytes into
// the body fields. We only emit the fixed signature so the format detector
// commits to RAR5; the rest of the bytes come straight from the fuzzer so
// the PoC (which already contains two "RaR!" signatures) is a valid seed and
// mutations freely drive split sizes / filter params.
static const uint8_t RAR5_SIG[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a small prefix to steer which concatenation shape we emit, then
    // treat the remainder as the raw RAR5 body. Give the fuzzer the whole
    // range of the shape byte.
    uint8_t shape = 0;
    const uint8_t *body = data;
    size_t body_len = size;
    if (size >= 1) {
        shape = data[0];
        body = data + 1;
        body_len = size - 1;
    }

    // Compose the container. For the PoC to remain valid as a seed, the body
    // bytes must reach the API unchanged after the leading signature; the PoC
    // itself begins with the RAR5 signature, so when shape selects "raw" we
    // pass the whole buffer through untouched.
    std::vector<uint8_t> container;

    switch (shape & 0x03) {
        case 0:
            // Raw passthrough: feed the fuzz bytes exactly as the reference
            // harness would (this keeps the recorded PoC a valid seed).
            container.assign(data, data + size);
            break;
        case 1:
            // Signature then body: emphasise the split-volume dialect by
            // prefixing one signature and letting the body carry a second.
            container.insert(container.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
            container.insert(container.end(), body, body + body_len);
            break;
        case 2:
            // Two signatures bracketing the body: nudge toward the
            // multi-volume merge_block path (second volume).
            container.insert(container.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
            container.insert(container.end(), body, body + body_len);
            container.insert(container.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
            break;
        default:
            // Body, then signature, then body again: a split layout where the
            // archive continues after an inline signature.
            {
                size_t half = body_len / 2;
                container.insert(container.end(), body, body + half);
                container.insert(container.end(), RAR5_SIG, RAR5_SIG + sizeof(RAR5_SIG));
                container.insert(container.end(), body + half, body + body_len);
            }
            break;
    }

    if (container.empty())
        return 0;

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // NEW ROUTE: enable ONLY the rar5 format (no support_format_all /
    // support_filter_all) so detection and dispatch run through a different
    // configuration path than the accepted harnesses.
    archive_read_support_format_rar5(a);

    int r = archive_read_open_memory(a, container.data(), container.size());
    if (r != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = nullptr;

    // Drive headers, then pump data through archive_read_data_block in a loop.
    // This is the distinct data route: block-based reads return offsets we can
    // check for monotonicity, and this path still flows into
    // do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters.
    int header_count = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++header_count > 64)
            break;

        const void *block = nullptr;
        size_t block_size = 0;
        la_int64_t offset = 0;
        la_int64_t prev_end = 0;
        int blocks = 0;

        for (;;) {
            int br = archive_read_data_block(a, &block, &block_size, &offset);
            if (br == ARCHIVE_EOF)
                break;
            if (br < ARCHIVE_WARN)
                break;

            // Metamorphic / invariant oracle: any correct decoder returns
            // data blocks whose byte ranges advance monotonically. A block
            // whose start offset lies before the end of the previous block
            // (for the same entry) means the window/offset bookkeeping that
            // run_filter / merge_block relies on has gone inconsistent --
            // the same unchecked-range assumption as the crash root cause,
            // surfaced as a wrong value rather than a raw overflow.
            if (block_size > 0) {
                if (offset < prev_end) {
                    fprintf(stderr,
                        "[oracle:rar5-block-offset] block offset %lld < "
                        "previous end %lld (size=%zu)\n",
                        (long long)offset, (long long)prev_end, block_size);
                    std::abort();
                }
                la_int64_t end = offset + (la_int64_t)block_size;
                if (end < offset) {
                    fprintf(stderr,
                        "[oracle:rar5-block-overflow] offset %lld + size %zu "
                        "overflowed\n",
                        (long long)offset, block_size);
                    std::abort();
                }
                prev_end = end;
            }

            if (++blocks > 4096)
                break;
        }

        // Also exercise the explicit skip path so unprocessed solid/split
        // data is extracted-and-disposed, which is where the multi-volume
        // merge_block window state is set up.
        archive_read_data_skip(a);
    }

    archive_read_free(a);
    return 0;
}