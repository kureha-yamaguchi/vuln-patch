#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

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
  // Keep the reference harness's bytes-to-API mapping: the entire (data, size)
  // buffer is handed to the reader callback verbatim, so the recorded PoC stays
  // a valid seed. We diverge by driving the parsed state through the
  // block-oriented data API (archive_read_data_block) rather than
  // archive_read_data / archive_read_data_skip, opening a distinct route into
  // do_unpack -> uncompress_file -> apply_filters -> run_filter ->
  // run_e8e9_filter -> circular_memcpy.

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Walk headers; for each entry drain its data through archive_read_data_block,
  // which is a public entry point none of the existing harnesses exercise. It
  // pumps rar5_read_data -> do_unpack -> uncompress_file, so the e8e9 filter
  // (and its unchecked circular_memcpy) runs along this alternate path.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t block_offset = 0;

    // Track that offsets reported by the block reader are monotonically
    // non-decreasing — a relation any correct streaming unpacker must respect.
    la_int64_t prev_end = 0;
    bool have_prev = false;

    int r;
    int iterations = 0;
    while ((r = archive_read_data_block(a, &block, &block_size,
                                        &block_offset)) == ARCHIVE_OK) {
      if (++iterations > 100000)
        break;

      // Oracle: a correct unpacker never reports a data block that begins
      // before the end of the previously reported block for the same entry.
      if (have_prev && block_offset < prev_end) {
        fprintf(stderr,
                "[oracle:rar5_block_offset_regress] block_offset=%lld < "
                "prev_end=%lld\n",
                (long long)block_offset, (long long)prev_end);
        std::abort();
      }

      // Oracle: block_size must not overflow when added to its offset.
      if (block_size > 0 &&
          block_offset > (la_int64_t)((int64_t)INT64_MAX - (int64_t)block_size)) {
        fprintf(stderr,
                "[oracle:rar5_block_size_overflow] off=%lld size=%zu\n",
                (long long)block_offset, block_size);
        std::abort();
      }

      prev_end = block_offset + (la_int64_t)block_size;
      have_prev = true;

      if (block_size == 0 && block == nullptr) {
        // Avoid spinning forever on degenerate zero-length blocks.
        if (iterations > 65536)
          break;
      }
    }

    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}