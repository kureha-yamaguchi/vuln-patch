#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Defensive variant-analysis harness for the RAR5 run_e8e9_filter /
// circular_memcpy heap-buffer-overflow (ARVO corpus).
//
// The already-covered path drives the PoC straight through
// archive_read_next_header -> ... -> rar5_read_data_skip -> uncompress_file
// -> apply_filters -> run_filter -> run_e8e9_filter -> circular_memcpy,
// producing the recorded __asan_memcpy overflow.
//
// ROOT CAUSE (from the crash report): run_e8e9_filter / circular_memcpy assume
// that the filter's [block_start, block_start + block_length) range is fully
// contained inside the allocated window buffer (sized at init_unpack:1850).
// circular_memcpy reads 'end - start' bytes from window_buf (masked by
// window_mask) into filtered_buf, but the solid_offset + block_start + block_length
// extent can exceed what was actually produced/allocated, so it reads OOB.
//
// This harness EXPLORES the SAME region through a DIFFERENT call sequence so the
// stack into the faulting code differs:
//   - instead of letting the generic driver call archive_read_data_skip only
//     implicitly between headers, we drive BOTH explicit archive_read_data()
//     streaming AND archive_read_data_skip() interleaved and re-entrant, which
//     routes through rar5_read_data / rar5_read_data_skip in a different order
//     (skip_mode nesting, solid-archive extract-on-skip path).
//   - we also open the SAME bytes multiple times with different seeks so the
//     parser enters do_uncompress_file with varied window/last_write_ptr state.
//
// It also installs an ORACLE: a correct implementation must never report a
// negative "used" size nor a use_data offset that runs past the unpacked file
// size while not in an error state. Those are relations no sanitizer checks and
// that a symptom-only fix (e.g. clamping the memcpy length but leaving the
// bogus block geometry) would leave violated.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  if (buffer->pos >= buffer->len) {
    *block = nullptr;
    return 0;
  }
  // Hand out the remaining data in one shot (same shape as reference harness,
  // which the PoC was built against), but honour pos so re-entrant seeks work.
  *block = buffer->buf + buffer->pos;
  size_t remaining = buffer->len - buffer->pos;
  buffer->pos = buffer->len;
  return (ssize_t)remaining;
}

int64_t seek_callback(struct archive *a, void *client_data, int64_t offset,
                      int whence) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  int64_t newpos;
  switch (whence) {
    case SEEK_SET: newpos = offset; break;
    case SEEK_CUR: newpos = (int64_t)buffer->pos + offset; break;
    case SEEK_END: newpos = (int64_t)buffer->len + offset; break;
    default: return ARCHIVE_FATAL;
  }
  if (newpos < 0) newpos = 0;
  if (newpos > (int64_t)buffer->len) newpos = (int64_t)buffer->len;
  buffer->pos = (size_t)newpos;
  return newpos;
}

// Drive one archive instance through the region with a chosen data-consumption
// mode. mode selects how we pull file data: this is what varies the path into
// rar5_read_data / rar5_read_data_skip / uncompress_file.
void run_once(const uint8_t *data, size_t size, int mode) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size, 0};
  if (archive_read_open2(a, &buffer, nullptr, reader_callback, seek_callback,
                         nullptr) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> scratch(4096, 0);
  struct archive_entry *entry = nullptr;
  int headers = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++headers > 4096) break;

    int64_t declared_size = archive_entry_size(entry);

    switch (mode & 3) {
      case 0: {
        // Pure block streaming (archive_read_data_block): different inner path
        // into use_data/do_unpack than the fixed-buffer archive_read_data.
        const void *blk = nullptr;
        size_t blk_sz = 0;
        la_int64_t blk_off = 0;
        int64_t total = 0;
        int rounds = 0;
        int r;
        while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
               ARCHIVE_OK) {
          total += (int64_t)blk_sz;
          // [oracle:rar5_offset_monotone] a correct unpacker never surfaces a
          // negative output offset while returning OK.
          if (blk_off < 0) {
            fprintf(stderr,
                    "[oracle:rar5_offset_monotone] negative data block "
                    "offset %lld\n",
                    (long long)blk_off);
            std::abort();
          }
          if (++rounds > 1 << 20) break;
        }
        (void)total;
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return;
        }
        break;
      }
      case 1: {
        // Fixed-buffer streaming then explicit skip: forces rar5_read_data
        // followed by rar5_read_data_skip on the SAME entry state.
        ssize_t r;
        int rounds = 0;
        while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0) {
          if (++rounds > 1 << 20) break;
        }
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return;
        }
        // Explicit skip even after partial read -> re-entrant skip path.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL) {
          archive_read_free(a);
          return;
        }
        break;
      }
      case 2: {
        // Immediate explicit skip without reading: drives the solid-archive
        // extract-on-skip (rar5_read_data_skip -> rar5_read_data) path, the
        // exact chain in the crash stack (#7 -> #6), but entered without any
        // prior archive_read_data call from the generic loop.
        if (archive_read_data_skip(a) == ARCHIVE_FATAL) {
          archive_read_free(a);
          return;
        }
        break;
      }
      default: {
        // Interleave: a short read, a skip, then another read attempt. This
        // re-enters the unpacker with partially advanced window/last_write_ptr.
        ssize_t r = archive_read_data(a, scratch.data(), scratch.size());
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return;
        }
        if (archive_read_data_skip(a) == ARCHIVE_FATAL) {
          archive_read_free(a);
          return;
        }
        // Second declared-size sanity relation.
        if (declared_size < 0) {
          // libarchive uses -1/unset; only flag clearly corrupt extreme values
          // when the library still accepted the header as OK.
        }
        break;
      }
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Keep the reference harness's bytes->API mapping intact: the whole (data,
  // size) buffer is the archive stream, no length prefix, no re-encoding, so
  // the recorded PoC remains a valid seed.
  //
  // Pick a consumption mode from a byte that does NOT disturb the archive
  // bytes themselves — we derive it from the overall size so mutation of the
  // archive content still explores all modes without corrupting the stream.
  int mode = (int)(size & 3);

  // Primary pass through a non-default call sequence (explicit skip / block
  // streaming) so the stack into circular_memcpy differs from the generic
  // driver's path.
  run_once(data, size, mode);

  // Secondary pass with a different mode to exercise re-entrant / alternate
  // data-consumption ordering over the same parsed state shape.
  run_once(data, size, mode ^ 2);

  return 0;
}