#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"

// Reader callback identical in spirit to the reference harness: hand the
// whole buffer once, then signal EOF. This keeps the recorded PoC's
// byte-to-API mapping exact so the seed still reaches the RAR5 unpacker.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;

  // Explore a DIFFERENT route into rar5_read_data / do_unpack / uncompress_file
  // than the reference harness: instead of archive_read_data() with a POSIX
  // read buffer, drive the lower-level archive_read_data_block() entry point,
  // which goes straight through rar5_read_data -> use_data / do_unpack ->
  // uncompress_file -> do_uncompress_file -> push_window_data -> push_data ->
  // push_data_ready -> update_crc -> crc32. This reaches the same region via
  // archive_read_data_block (a public entry no accepted harness uses as its
  // primary read path).
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    const void *block = NULL;
    size_t block_size = 0;
    la_int64_t block_offset = 0;

    // Metamorphic / consistency oracle state: the RAR5 unpacker claims output
    // streams are continuous (push_data_ready enforces
    // offset == last_offset + last_size). We independently track the expected
    // next offset from the block sizes/offsets handed back by the public API,
    // and flag any discontinuity that the library itself did not reject --
    // this is a relation any correct continuous-output unpacker must satisfy.
    int have_prev = 0;
    la_int64_t expected_next = 0;

    int r;
    while ((r = archive_read_data_block(a, &block, &block_size,
                                        &block_offset)) == ARCHIVE_OK) {
      if (have_prev) {
        if (block_offset < expected_next) {
          // Overlapping / backwards output block slipped past the library's
          // own continuity check -- a genuine invariant violation.
          fprintf(stderr,
                  "[oracle:rar5-continuity] block_offset=%lld < expected=%lld "
                  "(size=%zu)\n",
                  (long long)block_offset, (long long)expected_next,
                  block_size);
          std::abort();
        }
      }

      // Touch the returned bytes to ensure the pointer/size the API handed us
      // is actually valid (sanitizer will catch an out-of-bounds buffer here,
      // mirroring the kind of memory the crc32 frame walks over).
      if (block != NULL && block_size > 0) {
        const volatile uint8_t *p = reinterpret_cast<const uint8_t *>(block);
        volatile uint8_t sink = 0;
        sink ^= p[0];
        sink ^= p[block_size - 1];
        (void)sink;
      }

      expected_next = block_offset + (la_int64_t)block_size;
      have_prev = 1;

      block = NULL;
      block_size = 0;
      block_offset = 0;
    }

    if (r == ARCHIVE_FATAL)
      break;
    // ARCHIVE_EOF for this entry: move on to next header.
  }

  archive_read_free(a);
  return 0;
}