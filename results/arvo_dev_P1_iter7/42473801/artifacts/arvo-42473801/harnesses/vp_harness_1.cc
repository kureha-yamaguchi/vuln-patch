#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// Reference-harness reader: hands the whole buffer to libarchive in one shot.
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

// ---------------------------------------------------------------------------
// H2: run_arm_filter
//
// We want to drive the rar5 reader into run_filter() dispatching to the
// FILTER_ARM branch, where the file-controlled block_start / block_length
// descriptor is used to index the decompressed window buffer with no clamp
// against the amount of data actually produced (the same root cause that lets
// run_e8e9_filter / circular_memcpy overread).
//
// The real RAR5 filter descriptor and compressed-stream encoding are far too
// intricate to synthesise byte-perfectly here, so instead we build a minimal
// valid RAR5 container shell (signature + the parts the parser walks) around
// the fuzzer-controlled payload. The seed PoC already encodes the compressed
// stream that reaches the filter machinery; by keeping the magic/version
// framing fixed and splicing the fuzz bytes into the body, the fuzzer starts
// inside the RAR5 dialect and its mutations explore alternate filter types
// (FILTER_ARM among them) and alternate block_start/block_length values.
//
// We deliberately pass the whole fuzzed range through unchanged for the body:
// the controlling fields (filter type, block_start, block_length) live in the
// compressed payload and we hand libArchive the full span so they are never
// clamped to "safe" values.
// ---------------------------------------------------------------------------

static const uint8_t kRar5Signature[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a little payload to be worth running.
  if (size < 1)
    return 0;

  // Build the container. If the fuzz input already begins with the RAR5
  // signature (the PoC does), hand it through verbatim so the recorded seed
  // and its mutations stay valid. Otherwise, prepend the fixed signature so
  // the fuzzer starts inside the RAR5 format and only has to shape the body
  // (where the filter descriptor fields live).
  std::vector<uint8_t> container;

  bool has_sig = (size >= sizeof(kRar5Signature)) &&
                 (memcmp(data, kRar5Signature, 4) == 0);

  if (has_sig) {
    container.assign(data, data + size);
  } else {
    container.reserve(sizeof(kRar5Signature) + size);
    container.insert(container.end(), kRar5Signature,
                     kRar5Signature + sizeof(kRar5Signature));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Only the RAR5 format is needed; keeping it narrow focuses the fuzzer on
  // the region of interest and keeps per-input cost low. Filters off: the
  // body is already a raw rar stream in the PoC's shape.
  archive_read_support_format_rar5(a);

  Buffer buffer = {container.data(), container.size()};

  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  // Walk headers. For solid RAR5 archives, header advancement itself triggers
  // rar5_read_data_skip -> ... -> apply_filters -> run_filter (the FILTER_ARM
  // branch for an ARM filter descriptor), which is exactly the path we want to
  // exercise. We also pull data for each entry to drive the non-solid /
  // archive_read_data route through do_unpack -> uncompress_file for good
  // measure, so this harness covers both the skip-mode and read-mode entries
  // into the filter dispatch.
  std::vector<uint8_t> out(getpagesize());
  struct archive_entry *entry = nullptr;

  int header_budget = 32;  // bound re-entrant/looping work for speed.
  while (header_budget-- > 0 &&
         archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    la_ssize_t r;
    int data_budget = 4096;
    while (data_budget-- > 0 &&
           (r = archive_read_data(a, out.data(), out.size())) > 0) {
      // consume
    }
    if (data_budget <= 0)
      break;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}