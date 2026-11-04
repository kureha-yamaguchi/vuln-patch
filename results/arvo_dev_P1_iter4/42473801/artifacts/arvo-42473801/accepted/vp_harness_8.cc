#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Memory reader used by the reference harness: hand the whole buffer to the
// library in one shot. Keep this mapping identical so the recorded PoC remains
// a valid seed (no length prefix, no re-encoding).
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
  // The PoC is a RAR5 solid archive with filter descriptors whose attacker
  // controlled block_start/block_length drive do_uncompress_file -> apply_filters
  // -> run_filter -> run_*_filter -> circular_memcpy. The crash is reached while
  // *skipping* the unprocessed data of a prior file inside the solid archive.
  //
  // NEW ROUTE (vs. accepted harnesses):
  //   * Use archive_read_next_header2() (the *2 public entry) instead of
  //     archive_read_next_header(); this drives _archive_read_next_header2
  //     directly with a caller-owned archive_entry.
  //   * Let the skip-before-next-header side effect (archive_read_data_skip
  //     invoked internally from _archive_read_next_header2 when the previous
  //     entry's data was not consumed) drive rar5_read_data_skip -> the solid
  //     extract-and-dispose path -> do_uncompress_file. This exercises the
  //     H5 coverage/offset trust in do_uncompress_file along a path that does
  //     NOT begin with an explicit archive_read_data_skip() call.
  //
  // The fuzzer owns the filter descriptor fields: we pass (data, size) through
  // unchanged (anchor), and we never consume the data of any entry, so the
  // library itself performs the solid skip when we ask for the next header.

  if (size < 8)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Caller-owned entry, used with the *2 entry point. This is the distinguishing
  // public API call: no accepted harness drives archive_read_next_header2.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  // Iterate headers WITHOUT consuming any file data. In a solid RAR5 archive
  // this forces _archive_read_next_header2() to run archive_read_data_skip()
  // on the previous (unconsumed) entry before parsing the next header, which
  // in rar5 means rar5_read_data_skip() must *extract and dispose* the prior
  // file's blocks -> uncompress_file -> do_uncompress_file -> apply_filters
  // -> run_filter with the untrusted filter offsets. The window/filter-range
  // assumption in do_uncompress_file (H5) is exercised here.
  //
  // Bound the loop so a malformed stream that keeps yielding RETRY-style
  // headers cannot spin forever; keep per-input work small.
  for (int i = 0; i < 64; ++i) {
    // Clear state between uses so we can reuse the same entry object.
    archive_entry_clear(entry);

    int r = archive_read_next_header2(a, entry);
    if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
      break;
    if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
      break;

    // Intentionally do NOT call archive_read_data / archive_read_data_skip:
    // leaving the entry's data unconsumed is precisely what makes the *next*
    // archive_read_next_header2() invoke the internal skip path (the solid
    // extract-and-dispose route into do_uncompress_file).
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}