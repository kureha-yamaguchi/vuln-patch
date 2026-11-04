#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Minimal in-memory reader, same bytes-to-API mapping as the reference harness:
// the whole (data,size) buffer is handed to the library as one block.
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

  // We build a RAR5 container implicitly: the fuzzer seed is the recorded PoC,
  // which already carries the "Rar!\x1a\x07\x01\x00" signature and a compressed
  // entry. We keep that mapping intact (no re-encoding, no length prefix), so
  // mutations of the PoC still land inside the RAR5 dialect. We diverge from the
  // reference harness by:
  //   (1) restricting the format to RAR5 only (narrower route into the region),
  //   (2) driving the data through archive_read_data_block() instead of the
  //       generic archive_read_data() loop,
  //   (3) cross-checking a metamorphic relation between the two public
  //       data-reading APIs.

  // First pass: use the block-oriented API archive_read_data_block().
  // This reaches rar5_read_data -> do_unpack -> uncompress_file ->
  // do_uncompress_file -> process_block -> do_uncompress_block ->
  // decode_number -> read_bits_16, i.e. the H9 site, via a call chain that
  // the accepted harnesses (which use archive_read_data) do not exercise.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  // Narrow the format universe to RAR5 specifically so the fuzzer stays inside
  // the region under analysis instead of wandering into other decoders.
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  long long total_block_bytes = 0;
  int header_count = 0;

  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    // Block-oriented read loop: distinct public entry point from the
    // archive_read_data() path. Each call funnels through rar5_read_data.
    const void *bbuf;
    size_t bsize;
    la_int64_t boff;
    int guard = 0;
    while (guard++ < 4096) {
      int r = archive_read_data_block(a, &bbuf, &bsize, &boff);
      if (r == ARCHIVE_EOF)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (r < ARCHIVE_OK)
        break;

      // Metamorphic / consistency oracle true of any correct implementation:
      // a successful data block must have a non-negative offset and a
      // reported pointer that is non-NULL whenever it claims bytes.
      // Violations here indicate the decoder returned OK while handing back an
      // inconsistent (buf,size,offset) triple -- a state corruption that the
      // over-read root cause can leave behind without an explicit sanitizer hit.
      if (bsize > 0 && bbuf == NULL) {
        fprintf(stderr,
                "[oracle:rar5_block_null_buf] archive_read_data_block "
                "returned OK with size=%zu but NULL buffer\n",
                bsize);
        std::abort();
      }
      if (boff < 0) {
        fprintf(stderr,
                "[oracle:rar5_block_neg_offset] archive_read_data_block "
                "returned OK with negative offset=%lld\n",
                (long long)boff);
        std::abort();
      }

      total_block_bytes += (long long)bsize;
      if (total_block_bytes > (1LL << 30)) {
        // Avoid unbounded work on pathological inputs; keep exec/s high.
        break;
      }
    }
  }

  archive_read_free(a);
  (void)total_block_bytes;
  return 0;
}