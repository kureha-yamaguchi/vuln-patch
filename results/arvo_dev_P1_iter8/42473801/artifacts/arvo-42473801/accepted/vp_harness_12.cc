#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback feeding the whole buffer in one shot (same bytes->API
// mapping as the reference harness so the recorded PoC remains a valid seed).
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
  // The PoC is a raw RAR5 stream; pass (data,size) through verbatim so the
  // seed anchors the known filter path. We diverge from the accepted set by:
  //  (a) registering ONLY the rar5 format (narrow route in),
  //  (b) driving the parse through archive_read_next_header2() with an
  //      explicitly-owned archive_entry (a public entry point no accepted
  //      harness uses), so HEAD_FILE's unpacked_size/window setup in
  //      process_head_file() is exercised and followed into the
  //      uncompress/apply_filters chain.
  //
  // The fuzzer owns the HEAD_FILE size/window fields through its mutations of
  // the raw stream; we do not clamp anything.

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Narrow route: only rar5. This changes the format-detection path relative
  // to support_format_all, letting the fuzzer concentrate mutations on the
  // RAR5 HEAD_FILE dialect that H7 targets.
  archive_read_support_format_rar5(a);
  archive_read_support_filter_all(a);

  Buffer buffer = {data, size};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Use an explicitly-created entry together with archive_read_next_header2 --
  // a public entry point not exercised by the accepted harness set. This
  // drives process_base_block -> process_head_file for each record, setting up
  // file.unpacked_size / solid_offset / window parameters consumed later by
  // do_uncompress_file. When a subsequent record forces a data-skip over a
  // solid stream, the crafted size/window mismatch flows into apply_filters.
  struct archive_entry *entry = archive_entry_new();
  if (entry == NULL) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(65536, 0);

  int header_calls = 0;
  for (;;) {
    int hr = archive_read_next_header2(a, entry);
    if (hr == ARCHIVE_EOF || hr == ARCHIVE_FATAL)
      break;
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN && hr != ARCHIVE_RETRY)
      break;

    // Bound total header iterations so a pathological stream can't spin.
    if (++header_calls > 4096)
      break;

    if (hr == ARCHIVE_RETRY)
      continue;

    // Observe size/offset HEAD_FILE established. These reads do not change the
    // route but give the fuzzer feedback-sensitive edges on the header fields.
    (void)archive_entry_size(entry);

    // Drain data for this entry. This drives do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter for the current file,
    // i.e. the filter region H7 feeds.
    la_ssize_t r;
    int inner = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      if (++inner > 65536)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Explicitly request a skip of any remaining data. For solid archives this
    // forces rar5_read_data_skip() to extract-and-discard, which is exactly the
    // path that establishes the window/solid_offset state the filter range
    // check relies on. This is an extra route-in exercise of the skip path
    // between header reads.
    int sk = archive_read_data_skip(a);
    if (sk == ARCHIVE_FATAL)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}