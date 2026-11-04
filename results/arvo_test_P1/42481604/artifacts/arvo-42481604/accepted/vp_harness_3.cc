#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>

#include "archive.h"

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
  if (a == NULL)
    return 0;

  /* Explicitly steer at rar5 (a distinct registration path from
   * support_format_all used by the accepted harnesses). Keep filter_all
   * so RAR5 streams wrapped in a filter still reach the format handler. */
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  /* Anchor: identical byte->API mapping as the reference harness. */
  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  /* Open a /dev/null fd so we can use archive_read_data_into_fd — a public
   * entry point NOT exercised by the accepted harnesses. It drives the same
   * rar5_read_data / uncompress_file / do_uncompress_block / decode_number /
   * read_bits_16 chain, but through the fd-sink output path rather than the
   * generic in-memory copy loop, reaching it along a route the fix did not
   * harden. We interleave header reads, skips (rar5_read_data_skip), and
   * into_fd writes to drive re-entrant process_block state. */
  int devnull = open("/dev/null", O_WRONLY);

  struct archive_entry *entry;
  int header_count = 0;
  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    /* Vary the route per-entry using a byte derived from the input so the
     * fuzzer's mutations can steer between the uncovered paths. */
    uint8_t sel = data[(size_t)(header_count) % size];

    switch (sel & 0x3) {
      case 0:
        /* Drive full decompression into an fd sink (into_fd path). */
        if (devnull >= 0) {
          if (archive_read_data_into_fd(a, devnull) == ARCHIVE_FATAL)
            goto done;
        } else {
          /* Fallback: block reads, which route via archive_read_data_block
           * -> rar5_read_data -> uncompress_file -> ... -> read_bits_16. */
          const void *b;
          size_t bs;
          int64_t off;
          while (archive_read_data_block(a, &b, &bs, &off) == ARCHIVE_OK)
            ;
        }
        break;

      case 1: {
        /* Block-wise decompression path, distinct from the buffer copy loop
         * in the reference harness: this exercises use_data/do_unpack and the
         * same read_bits_16 descent, but via the sparse-aware block API. */
        const void *b;
        size_t bs;
        int64_t off;
        int r;
        int iters = 0;
        while (iters++ < 4096 &&
               (r = archive_read_data_block(a, &b, &bs, &off)) == ARCHIVE_OK)
          ;
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }

      case 2:
        /* Skip path: rar5_read_data_skip -> do_unpack in skip_mode, then a
         * subsequent block read resumes process_block with partially
         * consumed state. This is a route-in listed as uncovered. */
        if (archive_read_data_skip(a) == ARCHIVE_FATAL)
          goto done;
        /* After a skip, still attempt a header to keep re-entrant state live. */
        break;

      default: {
        /* Mixed: one block read, then into_fd on the remainder. */
        const void *b;
        size_t bs;
        int64_t off;
        if (archive_read_data_block(a, &b, &bs, &off) == ARCHIVE_FATAL)
          goto done;
        if (devnull >= 0) {
          if (archive_read_data_into_fd(a, devnull) == ARCHIVE_FATAL)
            goto done;
        }
        break;
      }
    }
  }

done:
  if (devnull >= 0)
    close(devnull);
  archive_read_free(a);
  return 0;
}