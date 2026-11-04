#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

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
  ssize_t len = buffer->len;
  buffer->len = 0;
  return len;
}

// Drive the PoC bytes through the RAR5 reader, but take the data-SKIP route
// (archive_read_data_skip -> rar5_read_data_skip) which forces solid/split
// archives to re-extract and run the filter/merge_block window machinery,
// rather than only the plain archive_read_data route the reference uses.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY: the entire
  // (data, size) buffer is handed to the reader callback with no prefix,
  // no length header, no re-encoding. This keeps the recorded PoC valid.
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

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;

  // Use the low byte of the input to decide, per-header, whether to take the
  // explicit data-skip route (new route into rar5_read_data_skip, which for
  // solid/split multi-volume RAR5 re-extracts data and drives apply_filters /
  // merge_block) or the plain read-data route the reference harness takes.
  // This lets the fuzzer explore the split/multi-volume (merge_block) path
  // the second "RaR!" signature in the PoC already hints at.
  size_t idx = 0;
  int guard = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++guard > 4096)
      break;

    unsigned char selector = (size > 0) ? data[idx % size] : 0;
    idx++;

    if (selector & 0x01) {
      // NEW ROUTE: explicitly skip this entry's data. For solid / split
      // RAR5 archives this forces rar5_read_data_skip to extract-and-dispose,
      // reaching do_uncompress_file -> apply_filters -> run_filter and the
      // window/merge_block machinery through a path the plain data loop and
      // the other accepted harnesses do not drive.
      int rs = archive_read_data_skip(a);
      if (rs == ARCHIVE_FATAL)
        break;
    } else {
      // Anchor route (reference-harness equivalent): consume the data.
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}