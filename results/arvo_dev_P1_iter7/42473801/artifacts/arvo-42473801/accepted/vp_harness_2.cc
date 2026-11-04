#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Build a non-solid RAR5 container around the fuzzer-owned payload and drive it
// through the *data* path (archive_read_open_memory + archive_read_data), so we
// reach circular_memcpy via do_unpack -> uncompress_file -> ... -> run_filter
// instead of the solid skip path the recorded PoC used.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve: first bytes are container-shaping knobs, remainder is the payload
    // that libarchive will parse as the RAR5 header/stream bytes. We DO NOT
    // clamp the filter block_start/block_length controlling fields: those live
    // in the payload and the fuzzer owns them fully.

    // The anchor PoC already begins with "Rar!" so the simplest faithful
    // mapping is to pass (data,size) straight through. But to open the new
    // (non-solid, data-extraction) route we also try a synthesized wrapper.

    // --- Route A: direct pass-through via archive_read_open_memory ---------
    // archive_read_open_memory is a distinct public entry point from the
    // reference harness's archive_read_open(reader_callback,...). This alone
    // opens a new in-route while keeping the PoC bytes-to-API mapping intact.
    {
        struct archive *a = archive_read_new();
        if (a) {
            archive_read_support_filter_all(a);
            archive_read_support_format_all(a);

            if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
                struct archive_entry *entry = NULL;
                int hdr;
                int headers = 0;
                while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
                    // Drive the *data* path (non-skip): this is the route into
                    // do_unpack -> uncompress_file -> apply_filters ->
                    // run_filter -> run_e8e9_filter -> circular_memcpy for a
                    // non-solid archive, distinct from the recorded skip path.
                    const void *buff;
                    size_t blk;
                    la_int64_t off;
                    int r;
                    while ((r = archive_read_data_block(a, &buff, &blk, &off))
                               == ARCHIVE_OK)
                        ;
                    if (r == ARCHIVE_FATAL)
                        break;
                    if (++headers > 8)
                        break;
                }
            }
            archive_read_free(a);
        }
    }

    // --- Route B: synthesized non-solid RAR5 wrapper ----------------------
    // Give the fuzzer a head start inside the non-solid dialect: emit the
    // fixed RAR5 signature and let the fuzzer-owned bytes populate the rest of
    // the stream (headers + compressed data defining the E8 filter). This way
    // the parser is already past magic detection and the mutated block_start/
    // block_length fields land directly where run_e8e9_filter consumes them.
    if (size >= 1) {
        static const uint8_t rar5_sig[8] = {
            0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
        };

        std::vector<uint8_t> buf;
        buf.reserve(sizeof(rar5_sig) + size);
        buf.insert(buf.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
        // Append the fuzzer payload verbatim as the header/stream region.
        buf.insert(buf.end(), data, data + size);

        struct archive *a = archive_read_new();
        if (a) {
            // Restrict to rar5 so mutations stay in the target format and the
            // fuzzer spends its budget on the window/filter machinery.
            archive_read_support_format_rar5(a);
            archive_read_support_filter_all(a);

            if (archive_read_open_memory(a, buf.data(), buf.size())
                    == ARCHIVE_OK) {
                struct archive_entry *entry = NULL;
                int hdr;
                int headers = 0;
                while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
                    // Non-solid archives extract via archive_read_data in the
                    // data state; this runs do_unpack on real block data and
                    // routes filter application through run_filter.
                    std::vector<uint8_t> sink(4096, 0);
                    la_ssize_t r;
                    while ((r = archive_read_data(a, sink.data(), sink.size()))
                               > 0)
                        ;
                    if (r == ARCHIVE_FATAL)
                        break;
                    if (++headers > 8)
                        break;
                }
            }
            archive_read_free(a);
        }
    }

    return 0;
}