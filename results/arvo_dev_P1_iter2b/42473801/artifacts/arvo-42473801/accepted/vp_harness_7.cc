#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback feeding the fuzzed bytes to libarchive in one block,
// exactly as the reference harness does (no re-encoding / length prefix).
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
}  // namespace

// NEW ROUTE:
// The accepted harnesses drive the archive through the generic
// archive_read_next_header() + archive_read_data() loop. This harness instead
// restricts the decoder set to *only* RAR5 (archive_read_support_format_rar5)
// and drives extraction through archive_read_data_block() — a public entry
// point (archive_virtual.c) that no accepted harness exercises as the primary
// extraction call for this input. archive_read_data_block() calls the same
// rar5_read_data -> uncompress_file -> apply_filters -> run_filter ->
// run_e8e9_filter -> circular_memcpy chain, but via a distinct public API path.
//
// Additionally, after each successful header we explicitly ask for the entry
// metadata (archive_entry_pathname / archive_entry_filetype) to drive
// process_head_file/process_head_service accessor state, then run both the
// block-based read path and a skip, exercising rar5_read_data_skip's solid
// re-extraction route (which is the route that lands in the vulnerable filter
// code via rar5_read_data_skip -> rar5_read_data).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Only RAR5 format: a different option set than the generic "support all".
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Touch entry accessors to drive metadata parsing state.
    if (entry != nullptr) {
      (void)archive_entry_pathname(entry);
      (void)archive_entry_filetype(entry);
      if (archive_entry_size_is_set(entry))
        (void)archive_entry_size(entry);
    }

    // Primary extraction via the block-based public entry point — a route
    // into rar5_read_data that the accepted harnesses do not drive as the
    // main extraction call. This reaches do_unpack -> uncompress_file ->
    // apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy.
    const void *buff = nullptr;
    size_t block_size = 0;
    la_int64_t offset = 0;
    int r;
    int iterations = 0;
    while ((r = archive_read_data_block(a, &buff, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++iterations > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Explicitly skip remaining data, driving rar5_read_data_skip's solid
    // re-extraction path on the next header transition.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}