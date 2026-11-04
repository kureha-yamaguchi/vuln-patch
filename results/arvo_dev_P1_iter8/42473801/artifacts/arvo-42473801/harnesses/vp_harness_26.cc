#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3: run_filter — malloc(flt->block_length) then run_e8e9_filter copies
// block_length bytes via circular_memcpy out of window_buf. A block_length
// that disagrees with the valid unpacked range overruns the allocation.
//
// Route differs from the reference harness in two ways that count:
//   1) we explicitly request RAR5 format support (archive_read_support_format_rar5)
//      and drive the stream through the per-block skip path by calling
//      archive_read_data_skip on each header — this exercises the
//      rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter
//      chain for solid archives, a different caller order than the reference
//      generic archive_read_data loop.
//   2) we keep the reference byte-to-API mapping (raw bytes straight into
//      archive_read_open_memory, no prefix, no re-encoding) so the recorded
//      PoC remains a valid seed.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the exact reference mapping: the whole (data,size) buffer is the
  // archive. Do not consume a prefix or re-encode.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Open a new route: enable RAR5 explicitly (plus everything else so the
  // PoC's RAR5 magic is still recognised).
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};

  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  std::vector<uint8_t> scratch(getpagesize(), 0);

  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // Divergence from reference: alternate between skipping (drives the
    // solid-archive rar5_read_data_skip -> uncompress_file -> apply_filters
    // -> run_filter path, where filtered_buf = malloc(block_length) is the
    // fix site) and reading, so the same parsed filter state is driven
    // through run_filter via both entry orders.
    if (header_count & 1) {
      // Skip path: for solid RAR5 this extracts-and-disposes a block,
      // reaching apply_filters/run_filter with the untrusted block_length.
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    } else {
      ssize_t r;
      int iter = 0;
      while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0) {
        if (++iter > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}