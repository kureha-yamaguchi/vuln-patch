#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3 route: drive the RAR5 decode path into decode_code_length via the
// archive_read_data_block entry point (NOT the archive_read_data loop that
// accepted harnesses already use). We register ONLY the rar5 format (never
// archive_read_support_format_all), so we avoid the duplicate-registration
// teardown SEGV in get_context, and we take a distinct public API route into
// the same region through archive_read_data_block + archive_read_data_skip.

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
  // The PoC is a complete RAR5 archive starting with "Rar!\x1a\x07\x01\x00".
  // Keep the reference harness's byte-to-API mapping: feed (data,size)
  // verbatim as the archive stream. No prefix consumption, no re-encoding.
  if (size < 8)
    return 0;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Only enable the RAR5 format path we are interrogating. This avoids the
  // unrelated duplicate-registration teardown bug and keeps the route focused
  // on the rar5 decoder's bit reader.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;
  while (header_count++ < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // NEW ROUTE: pull data via archive_read_data_block rather than the
    // archive_read_data(buf, size) loop the accepted harnesses use. This
    // reaches rar5_read_data -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> process_block -> do_uncompress_block, where the
    // num>=262 literal drives decode_code_length() reading extra length bits
    // off the (possibly short) compressed block buffer -- the H3 site.
    const void *block;
    size_t block_size;
    int64_t offset;
    int inner = 0;
    while (inner++ < 4096) {
      int r = archive_read_data_block(a, &block, &block_size, &offset);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (block_size == 0)
        break;
    }

    // Also exercise the skip path (rar5_read_data_skip -> rar5_read_data),
    // another route into the same decode region, for entries we didn't fully
    // drain above.
    archive_read_data_skip(a);
  }

  archive_read_free(a);
  return 0;
}