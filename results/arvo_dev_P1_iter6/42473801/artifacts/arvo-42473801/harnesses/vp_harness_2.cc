#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

// In-memory reader feeding the whole buffer in one shot.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We pass the fuzz bytes to the RAR5 reader the SAME way the reference
  // harness does: raw (data,size) handed to archive_read_open via the
  // in-memory reader. The recorded PoC is a valid RAR5 file and stays a
  // valid seed under this mapping. The fuzzer's mutations of block_start /
  // block_length / filter-type fields inside the compressed stream are what
  // steer into run_arm_filter / run_filter / circular_memcpy.
  //
  // We DIVERGE from the reference and from the accepted set by driving the
  // parsed state through archive_read_data_skip() (a public entry point no
  // accepted harness calls) instead of archive_read_data(). For a RAR5 solid
  // archive, archive_read_data_skip -> rar5_read_data_skip extracts (not
  // skips) the block, running apply_filters -> run_filter -> run_arm_filter
  // on the attacker-controlled filter descriptor. This is a second public
  // route into the exact filter-copy region named in the crash.

  if (size < 8)
    return 0;

  // --- Optional explicit carve so the fuzzer sees the controlling bytes
  //     wired straight to a public knob, without re-encoding the stream. ---
  // We do NOT re-encode the archive; the RAR5 structure lives entirely in
  // (data,size). We only read a couple of mode bits from the tail so this
  // harness explores multiple drain strategies around the same anchor.
  uint8_t mode = data[size - 1];

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Enable all so the RAR5 format handler claims the input exactly as the
  // reference harness does (the PoC is auto-detected as RAR5).
  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  // Walk headers. In a solid RAR5 archive, the filter-driven extraction for
  // the PREVIOUS entry happens inside rar5_read_header -> process_base_block
  // -> rar5_read_data_skip (the PoC's own skip-via-extract path) AND, if we
  // leave the archive in DATA state, inside _archive_read_next_header2's
  // archive_read_data_skip() leg. By choosing drain mode we exercise both
  // the header-internal skip and the explicit public skip.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // NEW ROUTE: explicit public archive_read_data_skip(). For solid RAR5
    // this calls rar5_read_data_skip -> rar5_read_data -> do_unpack ->
    // uncompress_file -> do_uncompress_file -> apply_filters -> run_filter
    // -> run_arm_filter / run_e8e9_filter / run_delta_filter, applying the
    // untrusted filter descriptor (block_start/block_length) against the
    // init_unpack() window. That is precisely the overflow site, reached via
    // a public entry no accepted harness uses.
    if (mode & 0x01) {
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Alternative drain: read a little data first (forces do_unpack), then
      // let the NEXT header's internal skip-extract run the filters. This
      // keeps the archive in DATA state so _archive_read_next_header2's own
      // archive_read_data_skip path is taken on the following iteration.
      std::vector<uint8_t> tmp(4096, 0);
      ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, tmp.data(), tmp.size())) > 0) {
        if (++guard > 256)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}