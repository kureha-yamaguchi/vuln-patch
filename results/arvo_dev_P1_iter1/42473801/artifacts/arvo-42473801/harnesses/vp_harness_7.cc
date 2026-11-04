#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Root-cause note:
//   The reported crash is a heap-buffer-overflow READ inside circular_memcpy,
//   invoked from run_e8e9_filter via run_filter/apply_filters. The underlying
//   assumption that the PoC violates is that a filter descriptor's
//   (block_start + block_length) range, offset by solid_offset, stays within
//   the window buffer allocated by init_unpack. A malformed RAR5 stream can
//   register a filter whose range exceeds the window, so circular_memcpy reads
//   past the allocation.
//
//   The already-known path reaches that memcpy through
//   rar5_read_data_skip -> rar5_read_data -> ... during HEADER processing
//   (process_base_block skipping leftover data of a solid file).
//
//   This harness deliberately routes the SAME input shape through a DIFFERENT
//   call sequence into the region: instead of letting the generic driver walk
//   headers and implicitly skip, we actively pull data with
//   archive_read_data_block() interleaved with header reads, and we read the
//   same archive TWICE with two independent archive objects. That drives the
//   do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters chain
//   from the DATA side (archive_read_data_block / use_data / do_unpack) rather
//   than solely from the solid-skip side, producing a distinct stack to the
//   filter-application region.
//
//   We ALSO add a tagged oracle that no sanitizer performs: a correct unpacker
//   must never report more uncompressed bytes than the entry's declared size.
//   If the library hands back more data than archive_entry_size() promised
//   (and the entry size was known/nonnegative), that is a semantic violation
//   that a symptom-only fix (clamping the overflow but still mis-tracking the
//   write pointer) would let slip through.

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

// Drive the archive in a "data-pull" mode distinct from the generic driver.
static void run_data_pull(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int header_loops = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_loops > 4096) break;

    la_int64_t declared = -1;
    if (archive_entry_size_is_set(entry))
      declared = archive_entry_size(entry);

    // Pull data with the block API (routes through do_unpack / use_data).
    const void *db = NULL;
    size_t dsize = 0;
    la_int64_t off = 0;
    la_int64_t total = 0;
    int r;
    int data_loops = 0;
    while ((r = archive_read_data_block(a, &db, &dsize, &off)) == ARCHIVE_OK) {
      total += (la_int64_t)dsize;

      // [oracle:rar5_overrun] A correct unpacker must not emit more bytes
      // than the declared entry size when that size is known.
      if (declared >= 0 && total > declared) {
        fprintf(stderr,
                "[oracle:rar5_overrun] emitted %lld bytes but entry size is "
                "%lld\n",
                (long long)total, (long long)declared);
        std::abort();
      }

      if (++data_loops > 100000) break;
    }
    if (r == ARCHIVE_FATAL) break;
  }

  archive_read_free(a);
}

// Second, generic skip-based pass with a *fresh* object: this exercises the
// solid-skip path (rar5_read_data_skip) re-entrantly on the same bytes, so a
// state-tracking bug that only manifests on re-read can surface.
static void run_skip_pass(const uint8_t *buf, size_t len) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int loops = 0;
  // Intentionally do NOT consume data between headers for most entries, forcing
  // the implicit skip inside _archive_read_next_header2 -> read_header ->
  // process_base_block -> rar5_read_data_skip.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++loops > 4096) break;
    // Occasionally pull a little data, occasionally not, to vary the ordering.
    if ((loops & 1) == 0) {
      std::vector<uint8_t> tmp((size_t)getpagesize(), 0);
      ssize_t rr;
      int inner = 0;
      while ((rr = archive_read_data(a, tmp.data(), tmp.size())) > 0) {
        if (++inner > 100000) break;
      }
      if (rr == ARCHIVE_FATAL) break;
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Same bytes-to-API mapping as the reference harness: feed (data, size)
  // straight through the reader callback, no re-encoding, no length prefix.

  // EXPLORE BEFORE ANCHOR: first drive the data-pull entry path (distinct
  // stack into apply_filters via do_unpack), then the generic skip path.
  run_data_pull(data, size);
  run_skip_pass(data, size);

  return 0;
}