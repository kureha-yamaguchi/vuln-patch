#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// New route into the rar5 filter region (apply_filters -> run_filter ->
// run_delta_filter / run_e8e9_filter / run_arm_filter via circular_memcpy).
//
// H1: drive a FILTER_DELTA (and any other) filter descriptor whose
// block_start / block_length exceed the window contents. Rather than
// re-finding the recorded crash through archive_read_data(), this harness
// opens a distinct consumer route by using archive_read_data_block()
// (a sibling public data-reading entry point) and by using the
// archive_read_next_header2()/archive_entry_* pair, which the accepted
// set does not use to drive the rar5 extraction path.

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
  // The RAR5 signature is "Rar!\x1a\x07\x01\x00". The fuzzer's seed PoC
  // already begins with this. We don't hard-code the PoC bytes; instead we
  // pass the fuzzed bytes through verbatim so that the seed (and its
  // mutations) feed directly into the real rar5 parser, keeping the
  // bytes-to-API mapping of the reference harness: raw (data, size) -> input
  // stream. The fuzzer owns the compressed stream that defines the filter
  // descriptors (type byte, block_start, block_length), which is exactly the
  // controlling field for H1.
  //
  // To make sure we land in the rar5 dialect even on mutations that corrupt
  // the leading magic, we build an input buffer that prefixes the canonical
  // signature when the fuzzed bytes don't already start with it. This keeps
  // the fuzzer "inside the right dialect" without re-encoding the payload.
  static const uint8_t rar5_sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                      0x07, 0x01, 0x00};

  if (size < 8)
    return 0;

  std::vector<uint8_t> input;
  bool has_sig = (size >= sizeof(rar5_sig)) &&
                 (memcmp(data, rar5_sig, sizeof(rar5_sig)) == 0);

  if (has_sig) {
    input.assign(data, data + size);
  } else {
    input.reserve(size + sizeof(rar5_sig));
    input.insert(input.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
    input.insert(input.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Only enable the rar5 format path; this keeps per-input work small and
  // forces the fuzzer's exploration into the rar5 filter machinery rather
  // than spending cycles probing dozens of unrelated formats.
  archive_read_support_filter_none(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {input.data(), input.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Use a caller-owned entry object and the _next_header2 entry point, a
  // sibling route not used to drive rar5 by the accepted set.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return 0;
  }

  int header_count = 0;
  while (header_count < 64) {
    int hr = archive_read_next_header2(a, entry);
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
      break;
    header_count++;

    // Drive the data path via archive_read_data_block(), a distinct public
    // consumer API from archive_read_data(). For solid rar5 archives the
    // extraction-while-skipping path (process_base_block ->
    // rar5_read_data_skip -> rar5_read_data -> do_uncompress_file ->
    // apply_filters -> run_filter -> run_delta_filter / run_e8e9_filter)
    // runs when the NEXT header is requested as well as here; reading data
    // blocks forces the filter application for the current entry.
    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t offset = 0;
    int data_iters = 0;
    int dr;
    while ((dr = archive_read_data_block(a, &block, &block_size, &offset)) ==
           ARCHIVE_OK) {
      if (++data_iters > 4096)
        break;
    }
    if (dr == ARCHIVE_FATAL)
      break;
  }

  archive_entry_free(entry);
  archive_read_free(a);
  return 0;
}