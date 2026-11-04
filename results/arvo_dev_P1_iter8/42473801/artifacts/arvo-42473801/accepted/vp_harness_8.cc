#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// Reader callback matching the reference harness's bytes->API mapping:
// hand the whole (buf,len) to the library as one block, no re-encoding.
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
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the PoC's bytes-to-API mapping: the fuzz bytes ARE the archive image.
  // We carve nothing out of the front (that would shift the RAR5 magic and
  // turn the seeded PoC into noise); instead we open a NEW ROUTE into the same
  // region by:
  //   (1) registering ONLY the rar5 format (not _format_all), which avoids the
  //       duplicate-registration teardown SEGV and keeps us inside rar5;
  //   (2) driving the parsed state with archive_read_data_block() instead of
  //       archive_read_data() -- a different public entry point into the
  //       uncompress/apply_filters/run_filter/circular_memcpy chain;
  //   (3) interleaving archive_read_data_skip() between headers, which reaches
  //       rar5_read_data_skip from the header-processing side (process_base_block
  //       / process_head_service solid path) distinct from the data-read side.
  if (size < 8)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Only the rar5 format: avoids archive_read_support_format_all re-registration
  // teardown path and keeps execution in the targeted region.
  int rr = archive_read_support_format_rar5(a);
  if (rr != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  Buffer buffer = {data, size};

  int op = archive_read_open(a, &buffer, nullptr, reader_callback, nullptr);
  if (op != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (header_count < 64) {
    int hr = archive_read_next_header(a, &entry);
    if (hr == ARCHIVE_EOF || hr == ARCHIVE_FATAL)
      break;
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
      break;

    header_count++;

    // Alternate between two different public data-draining entry points on
    // successive entries, so both the block-oriented and skip-oriented routes
    // into do_uncompress_file/apply_filters/run_filter are exercised against
    // the same parsed filter descriptors.
    if ((header_count & 1) == 0) {
      // Route A: skip -- drives rar5_read_data_skip (solid path extracts and
      // applies filters while disposing output).
      int sr = archive_read_data_skip(a);
      if (sr == ARCHIVE_FATAL)
        break;
    } else {
      // Route B: archive_read_data_block -- a public entry point not used by
      // the accepted harnesses; it calls into rar5_read_data / do_unpack /
      // uncompress_file / do_uncompress_file / apply_filters, where the
      // untrusted filter block_start/block_length (parsed by parse_filter)
      // are consumed by run_*_filter / circular_memcpy without validation.
      const void *blk = nullptr;
      size_t blk_size = 0;
      la_int64_t blk_off = 0;

      long long prev_off = -1;
      long long prev_end = -1;
      int guard = 0;
      int rc;
      while (guard++ < 4096) {
        rc = archive_read_data_block(a, &blk, &blk_size, &blk_off);
        if (rc == ARCHIVE_EOF || rc == ARCHIVE_FATAL)
          break;
        if (rc != ARCHIVE_OK && rc != ARCHIVE_WARN)
          break;

        // Oracle: archive_read_data_block must hand back blocks that are
        // monotonic in offset and non-overlapping for a single entry. The
        // unpacked window is produced in order; a block whose start lies
        // before the end of the previously returned block means the unpacker
        // handed out data it already handed out (or a corrupted offset),
        // which no correct implementation of an ordered decompressed stream
        // should do. This is a relation a crash-only sanitizer never checks.
        if (blk_size > 0) {
          long long cur_off = (long long)blk_off;
          long long cur_end = cur_off + (long long)blk_size;
          if (prev_end >= 0 && cur_off < prev_end) {
            fprintf(stderr,
                    "[oracle:rar5_block_overlap] block off=%lld end=%lld "
                    "overlaps previous end=%lld (prev_off=%lld)\n",
                    cur_off, cur_end, prev_end, prev_off);
            std::abort();
          }
          prev_off = cur_off;
          prev_end = cur_end;
        }
      }
      if (rc == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}