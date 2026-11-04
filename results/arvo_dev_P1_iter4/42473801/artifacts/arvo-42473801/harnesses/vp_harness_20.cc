#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3: run_arm_filter sibling route.
//
// The anchor (reference harness byte-to-API mapping) must be preserved so the
// recorded PoC still drives the RAR5 solid-archive filter path through
// rar5_read_data_skip -> rar5_read_data -> uncompress_file -> apply_filters ->
// run_filter -> run_arm_filter / circular_memcpy.
//
// To open a NEW ROUTE that no accepted harness has walked, this harness uses a
// different public entry-point / option combination than the reference and the
// prior harnesses:
//   * archive_read_open_filename / archive_read_open_fd are not available for
//     in-memory data, so we stay in-memory but use a DIFFERENT input assembly:
//     the SAME (data,size) bytes are first fed through a BLOCKED reader
//     (multi-block delivery via read_callback returning one byte at a time on a
//     configured split), which forces __archive_read_ahead / read_ahead to
//     exercise its buffering/copy path differently than the single-shot reader.
//   * We additionally drive the data-consumption through
//     archive_read_data_block() (a public entry no prior harness uses for this
//     route in combination with blocked delivery) and archive_read_data_skip().
//
// The exploration (blocked reader + data_block consumption) runs BEFORE the
// anchored next_header/skip calls so that on the FIXED build, where the overread
// is gone, the whole harness exercises the new route from the start.

namespace {

struct BlockedBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t block;        // delivery granularity
};

ssize_t blocked_reader(struct archive *a, void *client_data,
                       const void **out) {
  (void)a;
  BlockedBuffer *b = reinterpret_cast<BlockedBuffer *>(client_data);
  if (b->pos >= b->len) {
    *out = nullptr;
    return 0;
  }
  size_t remaining = b->len - b->pos;
  size_t chunk = b->block;
  if (chunk == 0) chunk = remaining;
  if (chunk > remaining) chunk = remaining;
  *out = b->buf + b->pos;
  b->pos += chunk;
  return static_cast<ssize_t>(chunk);
}

// A plain single-shot reader identical in spirit to the reference harness,
// used for the anchored pass that preserves the exact byte-to-API mapping.
struct OneShotBuffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t oneshot_reader(struct archive *a, void *client_data,
                       const void **out) {
  (void)a;
  OneShotBuffer *b = reinterpret_cast<OneShotBuffer *>(client_data);
  *out = b->buf;
  ssize_t n = static_cast<ssize_t>(b->len);
  b->len = 0;
  return n;
}

// Exploration pass: blocked delivery + data_block consumption.
void explore_blocked(const uint8_t *data, size_t size, size_t block) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  BlockedBuffer b;
  b.buf = data;
  b.len = size;
  b.pos = 0;
  b.block = block;

  if (archive_read_open(a, &b, nullptr, blocked_reader, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry = nullptr;
  int guard = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++guard > 64) break;

    // Drive data through archive_read_data_block() — this walks the same
    // uncompress_file / apply_filters / run_filter / run_arm_filter region
    // but via the data_block virtual entry with blocked read-ahead.
    const void *buff = nullptr;
    size_t s = 0;
    la_int64_t off = 0;
    int inner = 0;
    int r;
    while ((r = archive_read_data_block(a, &buff, &s, &off)) == ARCHIVE_OK) {
      if (++inner > 4096) break;
    }
    if (r == ARCHIVE_FATAL)
      break;
    // Also exercise the explicit skip path (solid archives extract-and-dispose).
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

// Anchored pass: exact reference byte-to-API mapping (single-shot reader),
// but driving the solid skip path via next_header + data_skip, which reaches
// rar5_read_data_skip -> run_filter -> run_arm_filter / circular_memcpy.
void anchor_oneshot(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  OneShotBuffer b;
  b.buf = data;
  b.len = size;

  if (archive_read_open(a, &b, nullptr, oneshot_reader, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> scratch(getpagesize(), 0);
  struct archive_entry *entry = nullptr;
  int guard = 0;
  ssize_t r;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++guard > 64) break;
    while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0)
      ;
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve a block-size selector from the trailing byte so the fuzzer owns the
  // delivery granularity for the exploration pass, without disturbing the
  // header bytes the RAR5 parser inspects at the front.
  size_t block;
  {
    uint8_t sel = data[size - 1];
    switch (sel & 0x03) {
      case 0: block = 1; break;        // one byte per read: stress read-ahead
      case 1: block = 3; break;
      case 2: block = 17; break;
      default: block = 0; break;       // 0 == deliver all at once
    }
  }

  // New route first: blocked reader + data_block consumption. On the fixed
  // build this runs fully and lets the fuzzer explore from a different
  // read-ahead buffering state into the filter region.
  explore_blocked(data, size, block);

  // Anchor: preserve the exact reference byte-to-API mapping so the recorded
  // PoC still reaches the filter path and reproduces the known site when the
  // bug is present.
  anchor_oneshot(data, size);

  return 0;
}