#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug probe for the RAR5 filter heap-buffer-overflow.
//
// Root cause: run_e8e9_filter / run_delta_filter / run_arm_filter copy
// [solid_offset + block_start, solid_offset + block_start + block_length)
// from window_buf (sized by init_unpack) via circular_memcpy, but the
// filter's block_start / block_length are attacker-controlled and are not
// validated against the window size. circular_memcpy then reads past the
// window allocation.
//
// The reference harness drives the generic archive API. Here we keep the
// exact bytes-to-API mapping (raw buffer fed through a reader callback, no
// re-encoding), but we EXPLORE the region differently:
//   * we exercise archive_read_data_skip() (the rar5_read_data_skip solid
//     path -> uncompress_file -> apply_filters -> run_filter route named in
//     the crash stack) as well as archive_read_data(), interleaved, so the
//     filter-apply code is driven through a different API-call order than
//     the reference harness;
//   * we re-open and re-parse the same bytes a second time from a clean
//     archive context, probing re-entrant/solid-state assumptions.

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

// Drive one archive to completion, varying how we consume data per entry
// based on a control byte stream. This pushes the rar5 filter machinery
// through both the data-read path and the data-skip (solid) path.
static void run_once(const uint8_t *buf, size_t len,
                     const uint8_t *ctrl, size_t ctrl_len) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;
  size_t ci = 0;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
         header_count++ < 4096) {
    // Pick a per-entry consumption strategy from the control stream.
    uint8_t mode = (ctrl && ctrl_len) ? ctrl[ci++ % ctrl_len] : 0;

    if ((mode & 0x03) == 0) {
      // Skip the body entirely: for solid rar5 this takes the
      // rar5_read_data_skip -> uncompress_file -> apply_filters route,
      // a different entry into the filter code than plain read_data.
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    } else if ((mode & 0x03) == 1) {
      // Fully read the body.
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Partial read then skip: forces filter application on partially
      // consumed window state, then jumps via the skip path.
      ssize_t r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size());
      if (r == ARCHIVE_FATAL)
        break;
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the PoC bytes-to-API mapping intact: the whole input is the
  // archive payload, fed as-is through the reader callback. We derive a
  // small control stream from a copy of the trailing bytes WITHOUT
  // altering what is passed to the archive reader (the archive still sees
  // the full, unmodified (data,size)).
  if (size == 0)
    return 0;

  // Primary run: anchored on the full, unmodified input. Control stream is
  // the input itself (used only to pick read/skip strategy), the archive
  // sees the full buffer.
  run_once(data, size, data, size);

  // Exploration run: re-parse the same bytes through a fresh context but
  // forcing the skip-dominant path, probing solid-archive re-entry
  // assumptions in rar5_read_data_skip / apply_filters.
  static const uint8_t skip_ctrl[1] = {0x00};
  run_once(data, size, skip_ctrl, sizeof(skip_ctrl));

  return 0;
}