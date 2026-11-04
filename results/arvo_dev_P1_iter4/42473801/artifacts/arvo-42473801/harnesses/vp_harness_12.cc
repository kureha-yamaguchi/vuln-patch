#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// Custom reader callback that hands the library the whole buffer at once,
// then signals EOF. This mirrors the reference harness' bytes->API mapping
// (no length prefix, no re-encoding) so the recorded PoC remains a valid seed.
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
  if (size < 8)
    return 0;

  // Build the archive handle, but force ONLY the RAR5 format so that the
  // fuzzer's mutated bytes stay inside the RAR5 dialect (the container the
  // crash lives in) instead of being interpreted as some other format.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Enable filters generically (gz/xz/etc are harmless passthrough here) and
  // restrict format detection to RAR5 only. archive_read_support_format_rar5
  // is the real public entry that installs the rar5 reader whose filter
  // runners we want to drive.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  // NEW ROUTE: use the generic archive_read_open with a streaming reader
  // callback (different open path than archive_read_open_memory used by the
  // anchored harness), so the rar5 reader pulls its data via read_ahead over a
  // callback stream. This changes how bytes_remaining / consume interact and
  // can drive do_unpack down a distinct path.
  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = NULL;

  // Iterate headers. For each entry, EXTRACT via archive_read_data_block
  // (the do_unpack / rar5_read_data route) rather than skipping. This forces
  // uncompress_file -> apply_filters -> run_filter -> circular_memcpy through
  // the do_unpack caller chain (the uncovered route-in) in addition to the
  // process_base_block skip-path that the solid flag already exercises when
  // moving between headers.
  int header_ret;
  int guard = 0;
  while ((header_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    // Defensive bound on how many entries/blocks we process per input so the
    // harness stays fast and never loops forever on a crafted archive.
    if (++guard > 4096)
      break;

    const void *block = NULL;
    size_t block_size = 0;
    la_int64_t offset = 0;

    // Pull decompressed data blocks for this entry. Each call runs the rar5
    // unpacker (do_unpack -> uncompress_file -> apply_filters -> run_filter),
    // exercising the filter range math against the allocated window with the
    // fuzzer-controlled filter descriptors spliced into the stream.
    int inner_guard = 0;
    int r;
    while ((r = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++inner_guard > 65536)
        break;
      // Touch the returned data lightly so the optimizer cannot discard the
      // extraction work; this also validates the buffer the unpacker handed
      // back is readable for its declared size (a sanitizer-backed oracle on
      // push_data_ready output).
      if (block != NULL && block_size > 0) {
        const volatile uint8_t *p = reinterpret_cast<const volatile uint8_t *>(block);
        volatile uint8_t sink = 0;
        sink ^= p[0];
        sink ^= p[block_size - 1];
        (void)sink;
      }
    }

    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}