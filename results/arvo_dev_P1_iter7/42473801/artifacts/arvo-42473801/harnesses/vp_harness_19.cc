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
  // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
  // (data,size) is handed to the reader callback as a single block, no
  // prefix consumed, no re-encoding. This keeps the recorded PoC valid.
  //
  // NEW ROUTE: instead of the generic format_all driver, open specifically
  // with the RAR5 format reader, use archive_read_next_header2 with a
  // caller-owned entry, and explicitly invoke archive_read_data_skip.
  // In a solid RAR5 archive, archive_read_data_skip -> rar5_read_data_skip
  // extracts (rather than seeks past) the stream, driving the same
  // do_uncompress_file / apply_filters / run_filter path that sizes
  // filtered_buf = malloc(flt->block_length) from the file-controlled
  // block_length. Exercising the skip path as the primary data driver is a
  // distinct call order into the filter machinery.

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Enable filters so compressed/framed containers still parse like the
  // reference harness, but restrict format to RAR5 so mutated inputs stay
  // concentrated on the under-fuzzed rar5 filter code.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);
  // Also allow the generic format set as a fallback so that non-rar5
  // mutations are not wasted (RAR5 reader is still registered and takes
  // priority for the "Rar!" magic the PoC carries).
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Caller-owned entry, driven through archive_read_next_header2 — a public
  // entry point distinct from the reference harness's next_header wrapper.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  int header_count = 0;
  while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Primary driver for this route: force the skip/extract path. In solid
    // RAR5 archives this extracts the stream through run_filter, where the
    // file-controlled block_length sizes filtered_buf. This is reached via
    // a different API call than archive_read_data.
    int sret = archive_read_data_skip(a);
    if (sret == ARCHIVE_FATAL)
      break;

    // Also do a bounded read loop (as the reference harness does) so that
    // inputs which do not go through the solid-skip path still drive the
    // decompressor. Use a modest fixed buffer.
    static const size_t kBufSize = 4096;
    unsigned char buf[kBufSize];
    ssize_t r;
    int guard = 0;
    while ((r = archive_read_data(a, buf, kBufSize)) > 0) {
      if (++guard > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}