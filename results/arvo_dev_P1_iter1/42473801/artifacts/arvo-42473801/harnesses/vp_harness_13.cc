#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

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
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    /* Query the entry (exercises archive_entry_* accessors). */
    int has_size = archive_entry_size_is_set(entry);
    la_int64_t declared = has_size ? archive_entry_size(entry) : -1;
    (void)archive_entry_mode(entry);
    const char *pn = archive_entry_pathname(entry);
    (void)pn;

    /* Drive the SAME input through archive_read_data_block instead of
     * archive_read_data. This is a different public data-retrieval entry
     * point that walks the same rar5 uncompress/apply_filters region but
     * with a different call sequence / stack into it. */
    const void *block_buf;
    size_t block_size;
    la_int64_t block_offset;

    long double total_bytes = 0;      /* total bytes handed to the app */
    int64_t last_end = 0;             /* end offset of previous block */
    int have_prev = 0;
    int r;
    int iter = 0;

    while ((r = archive_read_data_block(a, &block_buf, &block_size,
                                        &block_offset)) == ARCHIVE_OK) {
      if (++iter > (1 << 20))
        break;

      /* ---- Oracle checks: relations any correct unpacker must satisfy. ---- */

      /* (1) A reported block offset must never be negative. */
      if (block_offset < 0) {
        fprintf(stderr,
                "[oracle:negative_offset] archive_read_data_block returned "
                "negative offset %lld with size %zu\n",
                (long long)block_offset, block_size);
        std::abort();
      }

      /* (2) Blocks must be delivered in non-overlapping, forward order.
       * A correct unpacker never emits a block whose start sits before the
       * end of the previously emitted block. An overlap here would be a
       * symptom of the very offset/length confusion that drives
       * circular_memcpy/apply_filters out of bounds. */
      if (have_prev && block_offset < last_end) {
        fprintf(stderr,
                "[oracle:overlapping_block] block offset %lld < previous end "
                "%lld (block size %zu)\n",
                (long long)block_offset, (long long)last_end, block_size);
        std::abort();
      }

      /* Guard against overflow in the end computation itself. */
      if (block_size > (size_t)INT64_MAX ||
          block_offset > INT64_MAX - (int64_t)block_size) {
        fprintf(stderr,
                "[oracle:offset_overflow] offset %lld + size %zu overflows\n",
                (long long)block_offset, block_size);
        std::abort();
      }

      last_end = block_offset + (int64_t)block_size;
      have_prev = 1;
      total_bytes += (long double)block_size;

      /* (3) If the entry declared a size, the end of any emitted block must
       * not exceed it. The rar5 code checks "Unpacker has written too many
       * bytes" internally; if that guard is bypassed, more data than the
       * declared file size can be produced — exactly the class of bug that
       * mis-sized filtered_buf represents. We only assert when the archive
       * itself claims a definite size. */
      if (has_size && declared >= 0 && last_end > declared) {
        fprintf(stderr,
                "[oracle:size_overrun] delivered end %lld exceeds declared "
                "entry size %lld\n",
                (long long)last_end, (long long)declared);
        std::abort();
      }

      /* (4) Total bytes handed back must likewise not exceed declared size. */
      if (has_size && declared >= 0 &&
          total_bytes > (long double)declared) {
        fprintf(stderr,
                "[oracle:total_overrun] total delivered %.0Lf exceeds declared "
                "entry size %lld\n",
                total_bytes, (long long)declared);
        std::abort();
      }
    }

    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}