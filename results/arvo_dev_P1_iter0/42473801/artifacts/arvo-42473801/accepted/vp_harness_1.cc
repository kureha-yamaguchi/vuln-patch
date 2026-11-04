#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback that feeds the fuzz bytes to libarchive. We serve the whole
// buffer at once on the first call, then signal EOF. This matches the reference
// harness's bytes-to-API mapping so the recorded RAR5 PoC remains valid.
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

// This harness anchors on the exact PoC byte-mapping of the reference target
// (whole input handed straight to archive_read_open via a reader callback), but
// then diverges by driving the parsed RAR5 state through additional and
// alternate data-consuming entry points. The crash lives deep inside the RAR5
// filter machinery (run_e8e9_filter -> circular_memcpy): the filter block_start
// / block_length that index the window buffer are attacker-controlled and are
// not validated against the actual window size allocated by init_unpack(). Any
// path that forces apply_filters() to run a filter whose range exceeds the
// window is a sibling of the original bug. rar5_read_data_skip() (solid-mode
// extraction) and rar5_read_data() (normal extraction) are both such paths, so
// we exercise both: reading headers (which triggers skip-based extraction of
// the previous entry) AND reading data (which triggers direct unpacking).

static void run_one(const uint8_t *data, size_t size, bool read_data,
                    bool use_data_block) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    if (read_data) {
      if (use_data_block) {
        // Alternate data-consuming entry point: archive_read_data_block.
        const void *blk = nullptr;
        size_t blk_sz = 0;
        la_int64_t off = 0;
        int r;
        int iters = 0;
        while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
               ARCHIVE_OK) {
          if (++iters > 100000)
            break;
        }
        if (r == ARCHIVE_FATAL)
          break;
      } else {
        ssize_t r;
        int iters = 0;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0) {
          if (++iters > 100000)
            break;
        }
        if (r == ARCHIVE_FATAL)
          break;
      }
    }
    // When read_data is false, we never consume the entry's data here, so the
    // next archive_read_next_header() triggers archive_read_data_skip() ->
    // rar5_read_data_skip() -> (solid) rar5_read_data() extraction, driving the
    // alternate call path into apply_filters()/run_filter().
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve one selector byte from the tail to choose among the sibling call
  // paths, while leaving the main payload byte-identical to the reference
  // harness's mapping so the seeded PoC still reaches the filter code.
  uint8_t mode = data[size - 1];

  switch (mode & 0x03) {
    case 0:
      // Header-driven path: let skips (solid extraction) do the unpacking.
      run_one(data, size, /*read_data=*/false, /*use_data_block=*/false);
      break;
    case 1:
      // Direct archive_read_data path (reference-style data consumption).
      run_one(data, size, /*read_data=*/true, /*use_data_block=*/false);
      break;
    case 2:
      // Alternate data-block entry point.
      run_one(data, size, /*read_data=*/true, /*use_data_block=*/true);
      break;
    default:
      // Re-entrant/repeated use: exercise skip-only, then full read, to vary
      // the window/filter state the second pass observes.
      run_one(data, size, /*read_data=*/false, /*use_data_block=*/false);
      run_one(data, size, /*read_data=*/true, /*use_data_block=*/false);
      break;
  }

  return 0;
}