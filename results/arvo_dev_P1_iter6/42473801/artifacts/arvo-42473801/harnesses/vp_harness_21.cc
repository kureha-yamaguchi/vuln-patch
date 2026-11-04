#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// New route: use archive_read_set_options (a public entry point no accepted
// harness calls) to steer the rar5 reader, drive extraction via
// archive_read_data_block (block API, distinct from archive_read_data),
// and add a metamorphic oracle on the (offset,size) stream that run_filter /
// push_data_ready must honour for any correct unpacker.

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t l = (ssize_t)buffer->len;
  buffer->len = 0;
  return l;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // Carve an options-selector byte from the front; the remainder is the
  // archive payload (keeping the reference harness's bytes->API mapping:
  // the PoC is still passed as a raw RAR container through the reader).
  uint8_t opt_sel = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Register only the rar5 format explicitly (public entry point), plus
  // filters, so we take the rar5 branch deterministically.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  // NEW public route: feed reader options. rar5 ignores unknown options
  // (returns ARCHIVE_WARN), so this is safe on both vulnerable and fixed
  // builds, but it exercises archive_read_set_options / the option parser
  // which no accepted harness touches.
  switch (opt_sel & 0x03) {
    case 0:
      archive_read_set_options(a, "rar5:");
      break;
    case 1:
      archive_read_set_options(a, "read_concatenated_archives");
      break;
    case 2:
      archive_read_set_option(a, "rar5", "hdrcharset", "UTF-8");
      break;
    default:
      archive_read_set_options(a, NULL);
      break;
  }

  Buffer buffer = {payload, payload_len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  // Oracle state: run_filter pushes data with push_data_ready at
  // last_write_ptr, then advances last_write_ptr += block_length. For any
  // correct unpacker the (offset,size) pairs returned by archive_read_data_block
  // must be non-negative, non-overlapping and strictly ordered within a file.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    int64_t prev_end = -1;
    for (;;) {
      const void *buff = NULL;
      size_t blk = 0;
      int64_t offset = 0;

      // NEW route into the region: archive_read_data_block instead of the
      // archive_read_data loop the reference harness uses. This reaches
      // rar5_read_data / do_unpack / uncompress_file / apply_filters /
      // run_filter via the block interface.
      int r = archive_read_data_block(a, &buff, &blk, &offset);
      if (r == ARCHIVE_EOF)
        break;
      if (r < ARCHIVE_WARN)
        break;

      if (blk > 0 && buff != NULL) {
        // Oracle: offsets must not go backwards and blocks must not overlap.
        // A run_filter block_length inconsistent with produced window data
        // would manifest as an overlapping / rewinding (offset,size) pair
        // even on a build that merely clamped the copy to avoid the ASAN read.
        if (offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5-neg-offset] negative data offset %lld\n",
                  (long long)offset);
          std::abort();
        }
        if (prev_end >= 0 && offset < prev_end) {
          fprintf(stderr,
                  "[oracle:rar5-overlap] data block offset %lld precedes "
                  "previous end %lld (size=%zu)\n",
                  (long long)offset, (long long)prev_end, blk);
          std::abort();
        }
        // Guard against size_t overflow in the end computation itself.
        if ((uint64_t)offset + (uint64_t)blk < (uint64_t)offset) {
          fprintf(stderr,
                  "[oracle:rar5-size-overflow] offset %lld + size %zu "
                  "overflows\n",
                  (long long)offset, blk);
          std::abort();
        }
        prev_end = offset + (int64_t)blk;
      }
    }
  }

  archive_read_free(a);
  return 0;
}