#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/types.h>

#include "archive.h"

namespace {
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the PoC bytes->API mapping identical to the reference harness:
  // the raw (data,size) buffer is handed to the reader callback verbatim.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // NEW ROUTE: register only the RAR (v4/v5) format support instead of the
  // generic "support_format_all". This forces libarchive to commit to the
  // rar5 reader more directly for ambiguous inputs, steering through
  // process_base_block -> rar5_read_data_skip without the format-probing
  // overhead the accepted harnesses incur.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_rar(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Drive the parse. The key divergence from the accepted harnesses is the
  // read driver: instead of archive_read_data() into a fixed buffer, we use
  // archive_read_data_block(), which exercises use_data()/do_unpack() with a
  // different consume pattern, and we interleave explicit
  // archive_read_data_skip() calls. Both paths funnel into
  // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter
  // (the crash region) for solid archives, but via a route the existing
  // set does not drive.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    const void *block = nullptr;
    size_t blen = 0;
    la_int64_t boff = 0;
    la_int64_t prev_off = -1;

    int r;
    int block_count = 0;
    while ((r = archive_read_data_block(a, &block, &blen, &boff)) ==
           ARCHIVE_OK) {
      if (++block_count > 8192)
        break;

      // Metamorphic / invariant oracle: for a single entry's uncompressed
      // stream, archive_read_data_block() must report monotonically
      // non-decreasing offsets. A regression in the filter/window handling
      // (the same code region as the known overflow) can scramble
      // last_write_ptr accounting and surface here as a non-monotonic
      // offset even when ASan does not fire. Only assert when we actually
      // got a block of data.
      if (blen > 0) {
        if (prev_off >= 0 && boff < prev_off) {
          fprintf(stderr,
                  "[oracle:rar5-block-offset-monotonic] data block offset "
                  "went backwards: prev=%lld cur=%lld\n",
                  (long long)prev_off, (long long)boff);
          std::abort();
        }
        prev_off = boff;
      }
    }

    if (r == ARCHIVE_FATAL)
      break;

    // Explicitly skip any remaining data for this entry. This drives
    // rar5_read_data_skip() directly (solid archives extract-and-discard,
    // hitting uncompress_file -> apply_filters), a route into the crash
    // region distinct from the generic read-until-exhausted loop.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}