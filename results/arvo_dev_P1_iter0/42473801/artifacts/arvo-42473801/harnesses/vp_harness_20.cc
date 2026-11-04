#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 filter heap-buffer-overflow in
// run_e8e9_filter/circular_memcpy. The reference target drives the archive
// generically via archive_read_data(); here we instead exercise the
// rar5_read_data_skip() path (through _archive_read_next_header) which, for a
// solid archive, forces full extraction of the data stream during header
// skipping — i.e. do_unpack -> uncompress_file -> do_uncompress_file ->
// apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy, WITHOUT
// the caller ever invoking archive_read_data() on the entry.
//
// This is a different entry path into the touched filter code than the generic
// reference harness: the crash region is reached via the implicit skip of
// unconsumed data at the start of the next read_next_header, rather than via
// an explicit archive_read_data loop. If the fix only hardened the explicit
// data-read path, this sibling route can still drive the same root cause
// (filter block_start/block_length vs. window buffer size mismatch feeding
// circular_memcpy with an out-of-range copy range).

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
  // Keep the reference harness's bytes-to-API mapping intact: the whole input
  // is handed to the archive reader as a single memory block, no length prefix,
  // no re-encoding. This preserves the recorded PoC as a valid seed.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Drive the header loop WITHOUT the inner archive_read_data() loop.
  //
  // Each iteration of archive_read_next_header() begins (in
  // _archive_read_next_header2) by skipping any unconsumed data from the
  // previous entry via archive_read_data_skip() -> rar5_read_data_skip().
  // For a solid RAR5 archive, that skip actually runs the full unpack+filter
  // pipeline, which is exactly the path that reaches circular_memcpy.
  //
  // By intentionally NOT consuming entry data with archive_read_data(), we
  // force every entry's stream through the skip path, exercising a different
  // call order into the filter region than the reference harness.
  struct archive_entry *entry = nullptr;
  int header_count = 0;
  int64_t prev_position = -1;

  while (header_count < 4096) {
    int r = archive_read_next_header(a, &entry);

    if (r == ARCHIVE_EOF)
      break;
    if (r == ARCHIVE_FATAL)
      break;
    if (r != ARCHIVE_OK && r != ARCHIVE_WARN && r != ARCHIVE_RETRY)
      break;

    header_count++;

    // Metamorphic / progress oracle: the header reader must make forward
    // progress in the uncompressed stream, otherwise the header loop here
    // would spin without bound. archive_read_header_position() returns the
    // recorded start-of-header offset. For any correct implementation this
    // value must be monotonically non-decreasing across successive successful
    // headers, and the loop must eventually terminate (which the bounded
    // counter guards). A strictly decreasing position would indicate internal
    // state corruption in the header/skip machinery that no sanitizer flags.
    if (r == ARCHIVE_OK || r == ARCHIVE_WARN) {
      int64_t pos = archive_read_header_position(a);
      if (prev_position >= 0 && pos >= 0 && pos < prev_position) {
        fprintf(stderr,
                "[oracle:rar5_header_position_regress] header position went "
                "backwards: prev=%lld now=%lld\n",
                (long long)prev_position, (long long)pos);
        std::abort();
      }
      if (pos >= 0)
        prev_position = pos;
    }

    // Deliberately do NOT call archive_read_data() for OK/WARN entries.
    // The next archive_read_next_header() call will perform the implicit
    // data skip, driving the solid-archive extraction/filter path.
  }

  archive_read_free(a);
  return 0;
}