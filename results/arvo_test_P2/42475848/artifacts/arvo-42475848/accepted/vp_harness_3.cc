#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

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
  // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
  // (data,size) buffer is handed to the reader callback in one shot, with no
  // prefix consumed and no re-encoding. This is what makes the recorded PoC a
  // valid seed.

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // NEW ROUTE: register the RAR5 format via archive_read_support_format_by_code
  // (an uncovered public entry point that calls archive_read_support_format_rar5
  // directly), instead of the generic _all / direct _rar5 the other harnesses
  // use. Also register all filters so container framing still resolves.
  archive_read_support_filter_all(a);

  // ARCHIVE_FORMAT_RAR_V5 is the format code set by init_header for RAR5.
  int rc = archive_read_support_format_by_code(a, ARCHIVE_FORMAT_RAR_V5);
  if (rc != ARCHIVE_OK) {
    // Fall back to the explicit registrar so the input still reaches the
    // RAR5 parser region even if the code lookup path misbehaves.
    archive_read_support_format_rar5(a);
  }

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    // NEW ROUTE into the crash region: drive data extraction through
    // archive_read_data_block() (uncovered depth-1 entry point) rather than
    // archive_read_data(). This reaches the same rar5_read_data ->
    // uncompress_file -> do_uncompress_file -> push_window_data -> push_data ->
    // push_data_ready -> update_crc -> crc32 chain by a different public call,
    // exercising the sparse/offset bookkeeping that archive_read_data hides.
    const void *block;
    size_t block_size;
    int64_t offset;
    int64_t prev_offset = -1;
    int64_t prev_end = 0;

    int dr;
    while ((dr = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      // Metamorphic / invariant oracle: for a correct reader, successive data
      // blocks of a single entry must advance monotonically and must not
      // overlap the previously reported region. A violation here would reveal
      // the kind of window/offset confusion the window_mask fix was meant to
      // address, even when no sanitizer trap fires.
      if (prev_offset >= 0) {
        if (offset < prev_end) {
          fprintf(stderr,
                  "[oracle:rar5_block_overlap] offset %lld < previous end "
                  "%lld (block_size=%zu)\n",
                  (long long)offset, (long long)prev_end, block_size);
          std::abort();
        }
      }
      prev_offset = offset;
      // Guard against overflow in the invariant arithmetic itself.
      if (block_size > 0 &&
          offset > (int64_t)((uint64_t)INT64_MAX - (uint64_t)block_size)) {
        // Implausible size; let the library be the judge, don't false-positive.
        break;
      }
      prev_end = offset + (int64_t)block_size;

      if (block_size == 0)
        continue;
    }

    if (dr == ARCHIVE_FATAL)
      break;

    // Guard against pathological inputs producing an unbounded header stream.
    if (header_count > 4096)
      break;
  }

  archive_read_free(a);
  return 0;
}