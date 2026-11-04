#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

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

// Drive one archive session. `use_block_api` selects the alternate public
// data-reading entry point (archive_read_data_block) instead of the generic
// archive_read_data the reference harness uses. Both routes eventually lead,
// for solid RAR5 archives, through rar5_read_data_skip -> uncompress_file ->
// apply_filters -> run_e8e9_filter -> circular_memcpy. Reaching it via a
// SERVICE header (process_head_service) or via the block API is a distinct
// route into the under-fuzzed filter machinery.
void run_session(const uint8_t *data, size_t size, int use_block_api) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> scratch((size_t)getpagesize(), 0);
  struct archive_entry *entry = NULL;
  int headers = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++headers > 4096)
      break;

    // Touch entry metadata; this forces the header parse (process_head_file /
    // process_head_service) to have populated the entry, exercising the same
    // parsed state that feeds the solid-window filter route.
    (void)archive_entry_pathname(entry);
    (void)archive_entry_size(entry);

    if (use_block_api) {
      // archive_read_data_block is a separate public entry into the unpack
      // path (archive_virtual.c -> rar5_read_data -> do_unpack ->
      // uncompress_file -> apply_filters). The reference harness never calls
      // it, so this opens a new driver route into the filter region.
      const void *block = NULL;
      size_t blen = 0;
      int64_t boff = 0;
      int r;
      int guard = 0;
      while ((r = archive_read_data_block(a, &block, &blen, &boff)) ==
             ARCHIVE_OK) {
        if (++guard > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0) {
        if (++guard > 100000)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the PoC's bytes-to-API mapping intact: the entire (data,size) is fed
  // verbatim as the archive stream, exactly as the reference harness does, so
  // the recorded RAR5 PoC remains a valid seed.

  // Select the driver route from the first byte, but ALWAYS also run the
  // block-API route afterwards so that on a fixed build the fuzzer explores
  // both drivers from the same mutated input. The selector bit only reorders
  // which runs first; both are real work.
  int first_block = (data[0] & 1);

  run_session(data, size, first_block);

  // Second pass through the alternate public data-reading entry point. This
  // re-parses the same bytes and drives them through the sibling unpack
  // route (archive_read_data_block vs archive_read_data), giving the filter
  // machinery a second, independent driver that the accepted harnesses do
  // not use.
  run_session(data, size, first_block ? 0 : 1);

  return 0;
}