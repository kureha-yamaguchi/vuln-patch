#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// H3: run_filter — route in via the RAR5 format decoder reached through the
// public archive_read API. The root cause is that run_filter allocates
// filtered_buf = malloc(flt->block_length) and then every filter branch reads
// from window_buf over a span derived from block_start/block_length that is
// never validated against the window; an inconsistent block_length lets the
// copy overrun either the destination (filtered_buf) or the source window.
//
// We open a distinct route from the reference harness by registering ONLY the
// RAR5 format (not archive_read_support_format_all), which both avoids the
// unrelated duplicate-registration cleanup SEGV and makes the harness a
// dedicated RAR5 driver. We also scaffold the RAR5 signature in-harness so the
// fuzzer starts inside the right dialect, and we splice the fuzz bytes in after
// it so mutations exercise the filter descriptor fields (block_length etc.).

static const unsigned char kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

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
  // Keep per-input work bounded.
  if (size < 8)
    return 0;

  // Build the container in the harness: emit the fixed RAR5 magic, then splice
  // the fuzz bytes straight after it. If the fuzzed bytes already begin with
  // the signature (as the seed PoC does), don't double it up — pass them
  // through verbatim so the recorded PoC stays a valid seed with the exact
  // bytes-to-API mapping the reference harness used.
  std::vector<uint8_t> input;
  if (size >= 8 && memcmp(data, kRar5Sig, 8) == 0) {
    input.assign(data, data + size);
  } else {
    input.reserve(size + 8);
    input.insert(input.end(), kRar5Sig, kRar5Sig + 8);
    input.insert(input.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // NEW ROUTE: drive only the RAR5 decoder, not format_all. This avoids the
  // duplicate-registration cleanup bug and gives a clean dedicated path into
  // process_base_block -> rar5_read_data_skip -> uncompress_file ->
  // apply_filters -> run_filter.
  if (archive_read_support_format_rar5(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }
  // Allow compressed/encoded outer filters too, but no format_all.
  archive_read_support_filter_all(a);

  Buffer buffer = {input.data(), input.size()};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(64 * 1024, 0);
  struct archive_entry *entry = NULL;

  // Iterate headers; for each one drive the data path, which pulls the solid
  // archive through rar5_read_data_skip -> uncompress_file -> apply_filters ->
  // run_filter, where the unchecked block_length assumption lives. Also call
  // archive_read_data_skip explicitly (a public entry not used by the accepted
  // set) to exercise the skip-driven uncompress path that reaches run_filter.
  int hdr_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++hdr_count > 64)
      break;

    ssize_t r;
    int reads = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      if (++reads > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Drive the skip path too: in solid RAR5 archives this re-enters
    // rar5_read_data -> do_unpack -> uncompress_file -> apply_filters ->
    // run_filter via rar5_read_data_skip, a route the generic harness doesn't
    // explicitly stimulate.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}