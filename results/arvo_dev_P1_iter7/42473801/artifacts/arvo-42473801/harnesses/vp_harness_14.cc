#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// H1: run_delta_filter route into the rar5 filter-bounds region.
//
// NEW ROUTE vs. the accepted set:
//   * Only rar5 is registered (archive_read_support_format_rar5), never
//     archive_read_support_format_all / _cab / _iso9660 — avoids the
//     unrelated duplicate-registration get_context SEGV and keeps the trace
//     clean inside the rar5 region.
//   * Input is fed via a custom open() / read() / skip() client callback set
//     (archive_read_set_callback_data + archive_read_set_read_callback +
//     archive_read_set_skip_callback + archive_read_set_open_callback +
//     archive_read_open1) rather than archive_read_open_memory /
//     archive_read_open — a different public entry sequence into the parser.
//   * The data-drain uses archive_read_data_block (not archive_read_data)
//     and threads a HEAD_SERVICE-friendly loop, steering the solid-skip
//     decompress path toward run_delta_filter for FILTER_DELTA descriptors.
//
// The RAR5 bytes themselves come straight from (data, size) with the exact
// bytes->API mapping of the reference harness (no re-encoding, no length
// prefix), so the recorded PoC remains a valid seed; the uncovered client
// callback entry points and block-reader drain are what open the new route.

struct MemSource {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  bool served;
};

static int my_open(struct archive *a, void *client_data) {
  (void)a;
  MemSource *s = reinterpret_cast<MemSource *>(client_data);
  s->pos = 0;
  s->served = false;
  return ARCHIVE_OK;
}

static ssize_t my_read(struct archive *a, void *client_data,
                       const void **block) {
  (void)a;
  MemSource *s = reinterpret_cast<MemSource *>(client_data);
  if (s->served) {
    *block = nullptr;
    return 0;
  }
  // Serve the whole buffer in one shot, exactly like reader_callback in the
  // reference harness: raw bytes, no re-encoding.
  *block = s->buf;
  ssize_t n = static_cast<ssize_t>(s->len);
  s->served = true;
  s->pos = s->len;
  return n;
}

static int64_t my_skip(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  MemSource *s = reinterpret_cast<MemSource *>(client_data);
  if (s->served) return 0;
  int64_t avail = static_cast<int64_t>(s->len - s->pos);
  if (request > avail) request = avail;
  s->pos += static_cast<size_t>(request);
  if (s->pos >= s->len) s->served = true;
  return request;
}

static int my_close(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Only register the rar5 reader. This deliberately avoids
  // archive_read_support_format_all (and the duplicate-registration
  // get_context SEGV) and keeps us strictly inside the rar5 region.
  struct archive *a = archive_read_new();
  if (!a) return 0;

  // We still allow the "none" filter so the raw bytes reach the rar5 parser
  // without needing a decompression filter wrapper.
  archive_read_support_filter_none(a);
  archive_read_support_format_rar5(a);

  MemSource src;
  src.buf = data;
  src.len = size;
  src.pos = 0;
  src.served = false;

  // New public-entry sequence: client callbacks + archive_read_open1,
  // instead of archive_read_open_memory / archive_read_open.
  archive_read_set_callback_data(a, &src);
  archive_read_set_open_callback(a, my_open);
  archive_read_set_read_callback(a, my_read);
  archive_read_set_skip_callback(a, my_skip);
  archive_read_set_close_callback(a, my_close);

  if (archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64) break;  // keep per-input work bounded

    // Drain via archive_read_data_block (block API, not the byte-count API
    // the accepted set uses). This drives do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_delta_filter
    // for FILTER_DELTA filter descriptors in a solid archive, where the
    // block_start/block_length range is trusted against the window buffer.
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t block_offset = 0;
    int r;
    int iter = 0;
    while ((r = archive_read_data_block(a, &block, &block_size,
                                        &block_offset)) == ARCHIVE_OK) {
      if (++iter > 4096) break;
    }
    if (r == ARCHIVE_FATAL) break;

    // Also exercise the explicit skip path (solid archives extract-and-
    // dispose through rar5_read_data_skip -> rar5_read_data -> do_unpack),
    // another route into the filter machinery.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL) break;
  }

  archive_read_free(a);
  return 0;
}