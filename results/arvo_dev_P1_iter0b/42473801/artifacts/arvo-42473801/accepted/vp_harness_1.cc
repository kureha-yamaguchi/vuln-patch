#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// This harness drives the RAR5 reader's data-extraction path, which is where
// circular_memcpy / run_e8e9_filter / run_filter / apply_filters live. Those
// frames are only reachable by actually unpacking a (solid) RAR5 file: the
// filter buffer is sized to flt->block_length, but circular_memcpy copies the
// window range [solid_offset+block_start, solid_offset+block_start+block_length)
// without bounds-checking against either buffer, so a malformed filter range
// reads past the window / writes past the filtered_buf.
//
// To reach run_e8e9_filter you must:
//   - open the archive with the RAR5 format reader,
//   - walk headers (process_base_block -> rar5_read_data_skip for solid
//     archives, which actually extracts and runs filters),
//   - read data from file entries (do_unpack -> uncompress_file ...).
//
// The reference harness maps (buf,len) -> a single-shot read callback; we keep
// that mapping exactly so the recorded PoC remains a valid seed, then diverge by
// exercising both the header-walk extraction path AND explicit data reads,
// including the block-read entry point, to vary the call paths into the filter
// machinery.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// Exhaust data for the current entry using archive_read_data.
void drain_with_read_data(struct archive *a, std::vector<uint8_t> &scratch) {
  for (;;) {
    ssize_t r = archive_read_data(a, scratch.data(), scratch.size());
    if (r <= 0)
      break;
  }
}

// Exhaust data for the current entry using the block API (a different route
// into do_unpack / use_data than archive_read_data).
void drain_with_read_block(struct archive *a) {
  const void *b;
  size_t s;
  la_int64_t off;
  for (;;) {
    int r = archive_read_data_block(a, &b, &s, &off);
    if (r != ARCHIVE_OK)
      break;
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // One control byte decides which extraction strategy we use per run, so the
  // fuzzer can explore the distinct code paths that feed into the filter
  // machinery. The remainder is the archive payload (same bytes-to-API mapping
  // as the reference harness: the whole thing fed to the read callback).
  uint8_t mode = 0;
  const uint8_t *payload = data;
  size_t payload_len = size;
  if (size >= 1) {
    mode = data[0] & 0x03;
    // Keep the PoC usable as a seed: when there's no deliberate control byte
    // (seed is handed verbatim), we still want the full buffer to parse. The
    // first byte of a real RAR5 file is 'R' (0x52); 0x52 & 3 == 2, a valid
    // mode, and we pass the FULL buffer as payload so the signature survives.
  }

  // IMPORTANT: feed the full (data,size) to the archive, not a stripped copy,
  // so the recorded PoC (which starts with the RAR magic) is parsed intact.
  payload = data;
  payload_len = size;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {payload, payload_len};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> scratch(getpagesize(), 0);

  struct archive_entry *entry = nullptr;
  int header_count = 0;
  const int kMaxHeaders = 4096;

  // Walk the headers. For solid RAR5 archives, header-to-header transitions
  // themselves trigger rar5_read_data_skip -> rar5_read_data -> do_unpack ->
  // uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter, which is
  // precisely the crashing call chain. Reading data for each entry drives the
  // same machinery via a different top-level entry point.
  while (header_count++ < kMaxHeaders) {
    int hr = archive_read_next_header(a, &entry);
    if (hr == ARCHIVE_EOF)
      break;
    if (hr == ARCHIVE_FATAL)
      break;
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
      continue;

    switch (mode) {
      case 0:
        drain_with_read_data(a, scratch);
        break;
      case 1:
        drain_with_read_block(a);
        break;
      case 2:
        // Explicitly skip: forces the solid-archive extract-and-dispose path
        // in rar5_read_data_skip, which is exactly frame #7 of the crash.
        archive_read_data_skip(a);
        break;
      default:
        // Mixed: a partial read followed by a skip, exercising re-entrant use
        // of the unpack state (last_write_ptr / filter deque carried over).
        {
          ssize_t r = archive_read_data(a, scratch.data(), scratch.size());
          (void)r;
          archive_read_data_skip(a);
        }
        break;
    }
  }

  archive_read_free(a);
  return 0;
}