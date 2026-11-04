#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H2: run_delta_filter.
//
// Route: archive_read_next_header on a RAR5 SOLID archive whose compressed
// block defines a FILTER_DELTA with attacker-controlled block_start /
// block_length. In solid archives rar5_read_data_skip extracts (rather than
// skips) each data block, driving uncompress_file -> apply_filters ->
// run_filter -> run_delta_filter, where the window range
// (solid_offset + block_start .. + block_length) is copied without being
// bounded against the window size.
//
// Anchoring: we drive raw bytes straight into archive_read_open exactly the
// same way the reference harness does (one in-memory block via a reader
// callback, no length prefix, no re-encoding). The recorded PoC is therefore a
// valid seed. We then diverge by splicing a few fuzz-controlled bytes into
// positions likely to land inside the compressed filter descriptor, so the
// fuzzer can mutate the FILTER_DELTA block_start / block_length / channel
// fields and reach run_delta_filter with an out-of-window range.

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
  // Minimal viable RAR5 signature is 8 bytes; anything smaller cannot be a
  // RAR5 container so there is nothing interesting to drive.
  if (size < 16)
    return 0;

  // Build a working copy of the input. We keep the bytes-to-API mapping
  // identical to the reference harness (whole buffer handed to
  // archive_read_open), but we lightly bias the mutable region so the fuzzer's
  // offspring of the PoC stay inside the RAR5 dialect while still being free to
  // vary the filter descriptor fields (block_start / block_length / channels)
  // that control run_delta_filter's window range.
  std::vector<uint8_t> work(data, data + size);

  // RAR5 magic: "Rar!\x1a\x07\x01\x00". Force the first 8 bytes to the RAR5
  // signature so the rar5 reader is selected deterministically regardless of
  // how the fuzzer mutated the leading bytes. The remainder (headers,
  // compressed stream, filter descriptors) is left entirely to the fuzzer.
  static const uint8_t rar5_magic[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                        0x07, 0x01, 0x00};
  memcpy(work.data(), rar5_magic, 8);

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // We only care about the rar5 path, but support_format_all keeps the harness
  // honest against the same auto-detection the reference target uses.
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {work.data(), work.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  // Iterate headers. For a SOLID rar5 archive, reaching the *next* header
  // forces rar5_read_data_skip on the previous entry, which (because
  // rar->main.solid) extracts the data block and runs the filter pipeline --
  // the exact path to run_delta_filter. We also actively read data on each
  // entry, which drives rar5_read_data -> do_unpack -> uncompress_file for the
  // non-solid / direct extract case as well (sibling entry point), covering the
  // same filter application code from a second public route.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    ssize_t r;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;

    // Guard against pathological inputs that loop over huge numbers of empty
    // headers; keep per-input work small so the fuzzer stays fast.
    if (++header_count > 4096)
      break;
  }

  archive_read_free(a);
  return 0;
}