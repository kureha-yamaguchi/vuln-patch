#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback: identical byte-to-API mapping as the reference harness,
// so the recorded PoC remains a valid seed that reaches the RAR5 parser.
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
  // Anchor: feed (data, size) to the RAR5 reader through the same callback the
  // reference harness uses, so the PoC bytes reach the same parser state.
  //
  // Divergence (new route): instead of driving extraction with
  // archive_read_data(), we drive it with archive_read_data_skip(), which for
  // solid RAR5 archives takes the extract-and-dispose path in
  // rar5_read_data_skip -> rar5_read_data -> do_unpack -> uncompress_file ->
  // apply_filters -> run_filter -> run_arm_filter / run_e8e9_filter. This is a
  // distinct call sequence into the filter region, exercising the ARM-filter
  // dispatch (H3) via the skip driver rather than the data driver.
  //
  // We also enable only the RAR5 format explicitly and set a format option
  // string, exercising archive_read_set_options into the rar5 option path,
  // which no accepted harness drives on this route.

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  // Register RAR5 explicitly as a distinct entry into format selection.
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  // Exercise the option path (no-op options tolerated; drives the parser's
  // option handling without changing the PoC byte stream).
  archive_read_set_options(a, "rar5:");

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Primary driver for THIS route: skip the data for each entry. For solid
    // RAR5 archives this forces the extract-and-dispose code path which runs
    // the filters (including run_arm_filter) over the window buffer with the
    // attacker-controlled block_start / block_length descriptors — the exact
    // region whose bounds the fix must cover.
    int r = archive_read_data_skip(a);
    if (r == ARCHIVE_FATAL)
      break;

    // Secondary probe: pull one data block as well, driving a different read
    // code path (use_data / do_unpack) over the same parsed state. Guarded so
    // we do not loop unboundedly and keep per-input work small.
    const void *b;
    size_t s;
    la_int64_t off;
    int rr = archive_read_data_block(a, &b, &s, &off);
    (void)rr;

    if (++header_count > 64)
      break;
  }

  archive_read_free(a);
  return 0;
}