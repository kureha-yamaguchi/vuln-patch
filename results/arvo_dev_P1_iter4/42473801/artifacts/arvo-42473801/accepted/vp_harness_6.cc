#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reference reader callback: hands the whole buffer once, then signals EOF.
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

// ANCHOR: drive the PoC bytes through the API exactly as the reference harness
// does. This preserves the byte-to-API mapping so the seed PoC still reaches
// the rar5 filter path and reproduces whatever the vulnerable build does.
void drive_reference(const uint8_t *data, size_t size) {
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

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  ssize_t r;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

// NEW ROUTE: open the same bytes through a DIFFERENT public entry point
// (archive_read_open_memory), restrict to the rar5 format explicitly, and
// drive consumption with archive_read_data_block interleaved with
// archive_read_data_skip in an order the reference harness never uses.
//
// This reaches rar5_read_data_skip / do_unpack / uncompress_file via a
// distinct public call sequence: after each header we immediately perform a
// data_block read (which forces do_unpack / use_data) and then a data_skip
// (which in solid archives runs rar5_read_data_skip -> extract-and-dispose).
// On the vulnerable build the solid filter path still reaches run_filter /
// circular_memcpy; on a fixed build the whole sequence runs and the fuzzer
// explores this alternate route from here.
void drive_memory_block_skip(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  // Explicitly enable rar5 (and all) formats/filters via the public API.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  // Distinct public open entry point + distinct option toggle.
  // The option call is best-effort; a rejected option must not abort us.
  archive_read_set_option(a, "rar5", "hdrcharset", NULL);

  if (archive_read_open_memory(a, data, size) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break; // keep per-input work bounded

    // Route via archive_read_data_block (forces do_unpack / use_data on the
    // first data access for this entry).
    const void *block;
    size_t block_size;
    la_int64_t block_off;
    int rb = archive_read_data_block(a, &block, &block_size, &block_off);
    if (rb == ARCHIVE_FATAL)
      break;

    // Then explicitly skip the remainder. In solid rar5 archives this drives
    // rar5_read_data_skip's extract-and-dispose loop (the crash's frame #7).
    int rs = archive_read_data_skip(a);
    if (rs == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // 1) NEW ROUTE FIRST: on the fixed build this runs fully and lets the fuzzer
  //    explore the data_block + data_skip sequence through archive_read_open_memory.
  drive_memory_block_skip(data, size);

  // 2) ANCHOR: exact reference byte-to-API mapping so the recorded PoC still
  //    reaches the rar5 filter path.
  drive_reference(data, size);

  return 0;
}