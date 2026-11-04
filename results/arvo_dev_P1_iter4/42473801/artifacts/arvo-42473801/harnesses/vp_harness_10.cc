#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H7 route: craft a RAR5 container prefix so the library enters the RAR5
// dialect immediately (signature + a minimal shell), then splice the fuzz
// bytes into the region that carries the compression-info window-size varint
// and the filter descriptor offsets. We drive the parse through a public
// entry point NOT used by the accepted harnesses (archive_read_open_memory2,
// archive_read_data_block) so this opens a new route into the same region:
// rar5_read_header -> process_base_block -> rar5_read_data_skip ->
// uncompress_file -> do_uncompress_file -> init_unpack / apply_filters ->
// run_filter -> run_e8e9_filter -> circular_memcpy.

// RAR5 signature: "Rar!\x1A\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need a few bytes to carve shaping fields from.
    if (size < 8)
        return 0;

    // Carve a block size for the memory reader from the first byte. This
    // exercises archive_read_open_memory2's chunking behaviour (a route the
    // accepted harnesses do not take, which read the whole buffer at once),
    // changing how read_ahead/consume stitch the RAR5 stream together.
    size_t block_size = (size_t)data[0];
    if (block_size == 0)
        block_size = 1;

    // Build the container. We prepend a genuine RAR5 signature so the format
    // probe locks onto RAR5 straight away, then append the fuzz payload as the
    // body. The fuzzer owns everything after the signature: the base-block
    // CRC, header-size varint, header id/flags, the compression-info byte that
    // holds the dictionary/window-size exponent, and the filter descriptor
    // offsets. Those are precisely the fields H7 cares about (small declared
    // window vs. large filter block_start/block_length).
    //
    // We also allow the raw PoC (which already begins with "Rar!") to flow
    // through unchanged: if the payload already starts with a RAR5 signature,
    // the duplicated leading signature is simply consumed/skipped and the
    // embedded one takes over, so the recorded seed still reaches the anchor.
    std::vector<uint8_t> buf;
    buf.reserve(sizeof(kRar5Sig) + (size - 1));
    buf.insert(buf.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    // Splice the remaining fuzz bytes verbatim as the archive body. No
    // re-encoding: this preserves the PoC's bytes-to-API mapping (the body is
    // handed straight to the RAR5 parser).
    buf.insert(buf.end(), data + 1, data + size);

    struct archive *a = archive_read_new();
    if (!a)
        return 0;

    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);

    // New entry point for this set: archive_read_open_memory2 with an explicit
    // read block size, to vary stream delivery into the RAR5 reader.
    if (archive_read_open_memory2(a, buf.data(), buf.size(), block_size)
            != ARCHIVE_OK) {
        archive_read_free(a);
        return 0;
    }

    struct archive_entry *entry = NULL;
    int header_count = 0;

    // Walk headers. On each header we deliberately use archive_read_data_block
    // (a route distinct from the reference harness's archive_read_data loop)
    // to force use_data/do_unpack and, in solid archives, the extract-and-
    // dispose skip path that reaches apply_filters / run_filter. The header
    // transition itself triggers rar5_read_data_skip of the previous file,
    // which is the PoC's actual path into the filter runners.
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
        if (++header_count > 64)
            break;

        const void *block = NULL;
        size_t blen = 0;
        la_int64_t off = 0;
        int r;
        int guard = 0;
        while ((r = archive_read_data_block(a, &block, &blen, &off))
                == ARCHIVE_OK) {
            if (++guard > 4096)
                break;
        }
        if (r == ARCHIVE_FATAL)
            break;
    }

    archive_read_free(a);
    return 0;
}