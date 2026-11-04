#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the RAR5 e8e9/filter
// heap-buffer-overflow (circular_memcpy via run_e8e9_filter).
//
// Root cause: run_e8e9_filter / circular_memcpy read from
// rar->cstate.window_buf using (solid_offset + block_start + block_length),
// but the window_buf allocation in init_unpack is sized by window_size which
// is NOT validated against the filter's block_start/block_length. The filtered
// region is read out of the window buffer regardless of whether it actually
// fits. A sibling is any filter descriptor / solid-archive state that drives a
// read past the window_buf allocation (via the delta / arm / e8e9 branches of
// run_filter, or via the solid-skip path process_head_service ->
// rar5_read_data_skip that primes window state differently).
//
// This harness anchors on the reference harness's byte->API mapping (feed the
// raw bytes to archive_read_open via a reader callback), then EXPLORES by:
//   - driving the solid-archive skip path (rar5_read_data_skip in solid mode)
//     which re-enters uncompress_file -> apply_filters -> run_filter with a
//     window state established by skipping rather than normal extraction;
//   - exhausting read_data in multiple block sizes to force repeated
//     do_uncompress_file iterations and filter application;
//   - adding a metamorphic oracle on archive_entry size vs bytes actually
//     delivered that no sanitizer performs.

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

// Run one full read pass over the archive with a chosen data-read block size.
// read_block_size == 0 means "skip only" (never call archive_read_data), which
// forces the solid skip path via _archive_read_next_header2's data-skip.
static void run_pass(const uint8_t *data, size_t size, size_t read_block_size,
                     bool do_skip_each) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> block;
  if (read_block_size > 0)
    block.resize(read_block_size, 0);

  struct archive_entry *entry;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break; // avoid pathological loops

    // Metamorphic oracle setup: record the declared size (if the format set
    // one) so we can compare against the bytes the unpacker actually delivers.
    int64_t declared_size = -1;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    if (do_skip_each) {
      // Force the data-skip path. For solid RAR5 archives this drives
      // rar5_read_data_skip -> rar5_read_data -> do_unpack ->
      // uncompress_file -> apply_filters -> run_filter (the crash chain),
      // but through the skip entry rather than a direct read.
      archive_read_data_skip(a);
      continue;
    }

    if (read_block_size == 0) {
      // Rely on implicit skip performed by the next read_next_header call.
      continue;
    }

    int64_t total_delivered = 0;
    ssize_t r;
    int iters = 0;
    while ((r = archive_read_data(a, block.data(), block.size())) > 0) {
      total_delivered += r;
      if (++iters > 100000)
        break; // safety

      // Oracle: when the entry declares a size, a correct unpacker must never
      // deliver MORE uncompressed bytes than declared. run_filter writes
      // exactly flt->block_length bytes per filter and advances last_write_ptr;
      // a mis-sized window / filter (the root cause here) can cause the
      // unpacker to emit beyond the declared file size. This catches a fix
      // that merely suppresses the ASan read but leaves the length arithmetic
      // inconsistent.
      if (declared_size >= 0 && total_delivered > declared_size) {
        fprintf(stderr,
                "[oracle:rar5_overdeliver] delivered %lld > declared %lld "
                "bytes for a single entry\n",
                (long long)total_delivered, (long long)declared_size);
        std::abort();
      }
    }

    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve a small mode selector from the first byte, but keep the ENTIRE
  // input (including that byte) as the archive payload so the recorded PoC
  // remains a valid, unmodified seed: the reference harness feeds all bytes
  // verbatim, and so do we. The selector only chooses which EXTRA call paths
  // we exercise around that same parsed state.
  uint8_t mode = data[0];

  // Pass 1 — anchor: normal page-sized reads (mirrors reference harness),
  // which reaches the crash chain through rar5_read_data / do_unpack.
  {
    size_t page = (size_t)getpagesize();
    if (page == 0)
      page = 4096;
    run_pass(data, size, page, /*do_skip_each=*/false);
  }

  // Pass 2 — explore the solid-skip entry into the same filter code: force an
  // explicit archive_read_data_skip on every entry. In solid archives this
  // routes through rar5_read_data_skip -> uncompress_file -> apply_filters ->
  // run_filter with window state primed by skipping, a different call order
  // into circular_memcpy than the reference harness exercises.
  if (mode & 0x01) {
    run_pass(data, size, 0, /*do_skip_each=*/true);
  }

  // Pass 3 — explore small, odd read block sizes to force many
  // do_uncompress_file retry iterations (ARCHIVE_RETRY loop), repeatedly
  // re-entering apply_filters/run_filter and stressing the window/filter
  // length arithmetic across block boundaries.
  if (mode & 0x02) {
    size_t small = (size_t)(1 + (data[size > 1 ? 1 : 0] & 0x3f));
    run_pass(data, size, small, /*do_skip_each=*/false);
  }

  // Pass 4 — explore implicit skip (never call read_data); the implicit
  // data-skip inside _archive_read_next_header2 drives the solid skip path
  // yet again, a third distinct order of operations into the filter code.
  if (mode & 0x04) {
    run_pass(data, size, 0, /*do_skip_each=*/false);
  }

  return 0;
}