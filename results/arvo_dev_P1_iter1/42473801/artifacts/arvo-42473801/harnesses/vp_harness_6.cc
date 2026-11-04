#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Root cause: run_e8e9_filter / circular_memcpy read from window_buf over a
// range [solid_offset + block_start, solid_offset + block_start + block_length)
// derived from attacker-controlled filter descriptors, while the window
// allocation in init_unpack is sized independently. The crash is a read past
// window_buf.
//
// The already-walked path is: archive_read_next_header -> process_base_block ->
// rar5_read_data_skip (solid archive) -> uncompress_file -> ... -> run_filter.
//
// This harness drives the SAME input shape through a DIFFERENT call sequence of
// the region: instead of letting read_next_header's auto-skip-on-next-header
// drive data skipping, we explicitly pump archive_read_data() on every entry
// (the use_data / do_unpack route, exercising the rar5_read_data path with
// non-NULL buffers and real offset tracking rather than the triple-NULL skip
// path). We also interleave archive_entry queries so process_head_file /
// process_head_service metadata population runs, and we add a metamorphic
// oracle on the uncompressed byte stream that no sanitizer performs.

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

// Oracle: archive_read_data must never report having produced more bytes than
// the entry's declared size when that size is known and the stream is a normal
// (non-sparse) file. A filter/window miscalculation that corrupts the write
// pointer accounting would surface here as produced > declared even in the
// absence of a memory-safety trap (e.g. on a build where the overflow read
// happened to land in mapped memory). Any correct implementation that reports a
// finite unpacked_size and no sparse map must satisfy produced <= declared.
static void check_size_oracle(int64_t declared, int64_t produced,
                              int sparse_present) {
  if (sparse_present)
    return;
  if (declared < 0)
    return;
  if (produced > declared) {
    fprintf(stderr,
            "[oracle:rar5-produced-exceeds-declared] produced=%lld declared=%lld\n",
            (long long)produced, (long long)declared);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: whole (data,size)
  // handed to the reader callback, no re-encoding, no length prefix.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer((size_t)getpagesize(), 0);

  struct archive_entry *entry = NULL;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // EXPLORE BEFORE ANCHOR: touch entry metadata accessors so the
    // process_head_file / process_head_service metadata-population code
    // (archive_entry_set_*, pathname decode) is exercised prior to any data
    // read that could trip the known crash.
    int sparse_present = 0;
    int64_t declared = -1;
    if (entry) {
      (void)archive_entry_pathname(entry);
      (void)archive_entry_pathname_utf8(entry);
      (void)archive_entry_mode(entry);
      (void)archive_entry_mtime(entry);
      (void)archive_entry_filetype(entry);
      if (archive_entry_size_is_set(entry))
        declared = archive_entry_size(entry);
      if (archive_entry_sparse_count(entry) > 0)
        sparse_present = 1;
    }

    // ANCHOR: drive the SAME compressed stream through the explicit data-read
    // route (use_data / do_unpack -> uncompress_file -> apply_filters ->
    // run_filter -> run_e8e9_filter -> circular_memcpy) with non-NULL buffers
    // and real offset accounting, rather than the triple-NULL skip path that
    // the previously-walked header-auto-skip used.
    int64_t produced = 0;
    la_int64_t r;
    int iters = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      produced += (int64_t)r;
      if (++iters > 1 << 20)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Metamorphic / relational oracle on the reassembled byte count.
    check_size_oracle(declared, produced, sparse_present);
  }

  archive_read_free(a);
  return 0;
}