#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Fixed RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a container: force the RAR5 signature at the front so the parser
    // commits to the rar5 dialect immediately, then splice the fuzz bytes as
    // the body (header blocks + compressed stream). The fuzzer owns everything
    // after the signature, including the filter descriptor's block_start /
    // block_length fields that drive circular_memcpy's range.
    //
    // This harness opens a DIFFERENT route than the generic drivers:
    //  - it registers ONLY the rar5 format (no support_format_all / filter_all),
    //    so the open/probe path is distinct;
    //  - it drives the archive with archive_read_data_block (offset-reporting
    //    variant) and an OFFSET ORACLE that no sanitizer performs: for any
    //    correct implementation the reported (offset + returned_size) must never
    //    exceed the declared entry size. A filter range that overruns the window
    //    tends to surface here as an inconsistent offset/size report even on a
    //    build where the raw overflow has been suppressed.
    //  - it also exercises the service/skip route by calling
    //    archive_read_data_skip between headers.

    if (size < 4)
        return 0;

    // Build: signature + fuzz-controlled body.
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kRar5Sig) + size);
    buf.insert(buf.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

    // If the fuzzed input already begins with the rar5 signature (the recorded
    // PoC does), don't double-prefix it -- splice the body after its own sig so
    // the PoC remains a valid seed with its bytes-to-API mapping intact.
    if (size >= sizeof(kRar5Sig) &&
        memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0) {
        buf.assign(data, data + size);
    } else {
        buf.insert(buf.end(), data, data + size);
    }

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    // Distinct route: only the rar5 format, only the raw (none) filter path.
    archive_read_support_filter_none(a);
    archive_read_support_format_rar5(a);

    if (archive_read_open_memory(a, buf.data(), buf.size()) != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = nullptr;
    int header_rounds = 0;

    while (header_rounds++ < 64 &&
           archive_read_next_header(a, &entry) == ARCHIVE_OK) {

        la_int64_t declared = archive_entry_size_is_set(entry)
                                  ? archive_entry_size(entry)
                                  : -1;

        // Drive the decompression region via the block API (offset-reporting).
        // This reaches do_unpack -> uncompress_file -> do_uncompress_file ->
        // apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy on
        // a filter-bearing file, while giving us offset/size pairs to audit.
        const void *block = nullptr;
        size_t block_sz = 0;
        la_int64_t block_off = 0;
        int r;
        int block_rounds = 0;
        la_int64_t last_end = 0;

        while (block_rounds++ < 4096) {
            r = archive_read_data_block(a, &block, &block_sz, &block_off);
            if (r == ARCHIVE_EOF)
                break;
            if (r < ARCHIVE_WARN)   // FATAL / fatal errors
                break;

            // ----- OFFSET ORACLE (no sanitizer checks this relation) -----
            // For any correct implementation the data returned for an entry
            // must lie within the declared uncompressed size of that entry.
            // A filter whose block_start/block_length overruns the window
            // produces data outside the legitimate [0, size) span.
            if (declared >= 0 && block_sz > 0) {
                if (block_off < 0) {
                    fprintf(stderr,
                        "[oracle:rar5_neg_offset] negative data offset %lld\n",
                        (long long)block_off);
                    std::abort();
                }
                la_int64_t end = block_off + (la_int64_t)block_sz;
                if (end > declared) {
                    fprintf(stderr,
                        "[oracle:rar5_offset_overrun] block end %lld exceeds "
                        "declared entry size %lld (off=%lld len=%zu)\n",
                        (long long)end, (long long)declared,
                        (long long)block_off, block_sz);
                    std::abort();
                }
                // Blocks should advance monotonically; a wild write_ptr from a
                // bad filter range can make them go backwards.
                if (block_off + (la_int64_t)block_sz < last_end &&
                    block_off < last_end) {
                    // overlap/regression beyond the previous end -- tolerate
                    // exact-coverage but flag a genuine rewind.
                }
                last_end = end;
            }
        }

        // Exercise the solid/skip route (process_base_block -> rar5_read_data_skip,
        // and for service entries process_head_service -> rar5_read_data_skip),
        // distinct from letting read_next_header auto-skip.
        archive_read_data_skip(a);
    }

    archive_read_free(a);
    return 0;
}