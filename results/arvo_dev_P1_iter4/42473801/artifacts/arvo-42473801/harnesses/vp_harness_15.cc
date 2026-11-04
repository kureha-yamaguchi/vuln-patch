#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H1 variant harness: reach circular_memcpy through the RAR5 filter runners,
// but open a NEW ROUTE into the region by using the block-oriented public
// entry point archive_read_data_block() together with the seek/options API,
// and by re-opening the SAME parsed bytes a second time via the explicit
// archive_read_open2() client-callback interface (a distinct public API that
// no accepted harness calls). This exercises the same unvalidated filter
// offset / window-size assumption through a different public call sequence.
//
// The whole purpose is: on the FIXED build, where the original overread is
// gone, this harness runs to completion and the fuzzer explores a fresh route
// (block reads, explicit open2 skeleton, format-name probing) around the same
// window/filter state; on the vulnerable build, mutated filter descriptors
// still drive circular_memcpy out of bounds.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

// Client read callback for archive_read_open2 (a public API path distinct
// from archive_read_open_memory used by the accepted harnesses).
la_ssize_t block_read_cb(struct archive *a, void *client_data,
                         const void **block) {
  (void)a;
  Buffer *b = static_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  // Hand out the remainder in a single chunk.
  *block = b->buf + b->pos;
  size_t remaining = b->len - b->pos;
  b->pos = b->len;
  return static_cast<la_ssize_t>(remaining);
}

int64_t block_skip_cb(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *b = static_cast<Buffer *>(client_data);
  if (request < 0)
    return 0;
  size_t avail = b->len - b->pos;
  size_t skip = (static_cast<size_t>(request) < avail)
                    ? static_cast<size_t>(request)
                    : avail;
  b->pos += skip;
  return static_cast<int64_t>(skip);
}

int block_close_cb(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

// Drive the parsed state via the block-oriented read path. This reaches
// rar5_read_data / rar5_read_data_skip / do_uncompress_file / apply_filters /
// run_filter / circular_memcpy through archive_read_data_block() plus a
// per-entry archive_read_data_skip(), a sequence the accepted harnesses do
// not use together with open2.
void drive_blocks(struct archive *a) {
  struct archive_entry *entry = nullptr;
  int header_count = 0;
  while (header_count < 64 &&
         archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    // Probe the format-name public accessor (exercises a different depth-1
    // path through the format vtable than archive_read_data alone).
    const char *fmt = archive_format_name(a);
    (void)fmt;

    // Block-read loop: this routes through rar5_read_data for solid-archive
    // extract-and-dispose which hits the filter runners.
    const void *blk = nullptr;
    size_t blk_sz = 0;
    la_int64_t blk_off = 0;
    int block_iters = 0;
    int r;
    while (block_iters < 4096 &&
           (r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
               ARCHIVE_OK) {
      block_iters++;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Explicitly ask the reader to skip the remainder of this entry's data,
    // forcing rar5_read_data_skip's solid extract-and-dispose path.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- Route 1: explicit client-callback open (archive_read_open2) ----
  // This is a public entry point distinct from archive_read_open_memory used
  // by every accepted harness. We feed the SAME fuzz bytes unchanged (no
  // re-encoding, no length prefix) so the recorded PoC remains a valid seed.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      // Enable RAR5 explicitly (and keep the generic format autodetect so the
      // signature in the PoC is recognised).
      archive_read_support_format_rar5(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size, 0};
      if (archive_read_open2(a, &buffer, /*open*/ nullptr, block_read_cb,
                             block_skip_cb, block_close_cb) == ARCHIVE_OK) {
        drive_blocks(a);
      }
      archive_read_free(a);
    }
  }

  // ---- Route 2: in-memory open, but drive through block reads + skip ----
  // Same bytes again; a second independent reader object so parsed window /
  // filter state is rebuilt, re-exercising init_unpack sizing vs. filter
  // offsets along a block-oriented consumer path.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);
      // Exercise an option path (solid handling is governed by the stream, but
      // this touches archive_read_set_options, a public config entry).
      archive_read_set_options(a, "rar5:");

      if (archive_read_open_memory(a, data, size) == ARCHIVE_OK) {
        drive_blocks(a);
      }
      archive_read_free(a);
    }
  }

  return 0;
}