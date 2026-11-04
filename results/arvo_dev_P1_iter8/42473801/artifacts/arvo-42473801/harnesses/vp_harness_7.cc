#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H5: parse_filter route.
//
// Root cause: run_*_filter (via circular_memcpy) trust the attacker-supplied
// filter descriptor block_start / block_length (parsed in parse_filter) without
// verifying them against the window buffer size and the amount of data actually
// unpacked. parse_filter is the enabler: it reads block_start/block_length/type
// off the compressed stream and pushes them straight into the filter cdeque.
//
// This harness opens a NEW ROUTE into the RAR5 uncompress/filter region by
// driving a RAR5 container built in-harness, but using the SCANNING entry path
// (archive_read_support_format_rar5 only, NOT support_format_all, to avoid the
// unrelated double-registration teardown SEGV in get_context) and reaching the
// region through archive_read_data_skip in addition to the normal next_header /
// read_data loop. The fuzzer owns the raw bytes that become the var-sized
// block_start / block_length values inside parse_filter, so it is free to set
// them inconsistently with the window.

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

// A valid RAR5 signature so the scanner locks onto the RAR5 dialect from the
// first byte, rather than having to discover it. This mirrors the PoC's own
// leading "Rar!\x1a\x07\x01\x00" marker.
static const uint8_t kRar5Sig[] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep per-input work small; need at least a little payload to be useful.
  if (size < 8)
    return 0;

  // Build the variant's container in the harness: emit the fixed RAR5 magic so
  // the parser starts inside the right dialect, then splice the fuzz bytes in
  // after the signature. The fuzzer's mutations of (data,size) then vary the
  // base-block header, the compressed block header, and crucially the
  // var-sized block_start / block_length fields consumed by parse_filter.
  //
  // If the fuzz input already begins with the RAR5 signature (as the seed PoC
  // does), do not prepend a second one -- pass it straight through so the
  // recorded PoC's bytes-to-API mapping is preserved exactly.
  std::vector<uint8_t> container;
  bool has_sig = (size >= sizeof(kRar5Sig)) &&
                 (memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0);

  if (has_sig) {
    container.assign(data, data + size);
  } else {
    container.reserve(sizeof(kRar5Sig) + size);
    container.insert(container.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    container.insert(container.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // NEW ROUTE: register ONLY the RAR5 format (not support_format_all). This
  // avoids the unrelated double-registration teardown SEGV in get_context and
  // steers directly into the RAR5 region named in the crash.
  if (archive_read_support_format_rar5(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  Buffer buffer = {container.data(), container.size()};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry = NULL;

  // Drive the parsed state through the uncompress/filter chain. We mix
  // archive_read_data_skip (which in solid archives routes through
  // rar5_read_data_skip -> rar5_read_data -> uncompress_file -> ... ->
  // parse_filter / apply_filters) with a bounded read loop, exercising a
  // different call order than the reference harness.
  int headers = 0;
  while (headers < 64) {
    int hr = archive_read_next_header(a, &entry);
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
      break;
    ++headers;

    // Alternate the entry point used to consume the body: every other header
    // we skip the data (driving rar5_read_data_skip explicitly), otherwise we
    // read it out through archive_read_data. Both paths land in the filter /
    // uncompress region, but via different callers -- this is the new route.
    if (headers & 1) {
      int sr = archive_read_data_skip(a);
      if (sr == ARCHIVE_FATAL)
        break;
    } else {
      ssize_t r;
      int reads = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        if (++reads > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}