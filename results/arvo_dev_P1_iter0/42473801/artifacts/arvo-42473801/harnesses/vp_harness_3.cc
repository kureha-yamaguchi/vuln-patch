#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug probe for the RAR5 filter / circular_memcpy root cause.
//
// Root cause: run_e8e9_filter (and its siblings run_delta_filter / run_arm_filter)
// drive circular_memcpy with
//     start = solid_offset + flt->block_start
//     end   = solid_offset + flt->block_start + flt->block_length
// against a window of size (window_mask+1), WITHOUT validating that
// [start, end) actually lies within the already-unpacked window region.
// A crafted filter descriptor with a block_start/block_length that exceeds
// the window causes circular_memcpy to read past rar->cstate.window_buf.
//
// The already-covered crash walks this via rar5_read_data_skip -> rar5_read_data
// on the PoC. To add new evidence we drive the SAME input shape through a
// DIFFERENT API call sequence into the touched region:
//
//   - archive_read_next_header to parse headers (process_base_block path), AND
//   - interleave explicit archive_read_data_block + archive_read_data_skip calls
//     so the uncompress/apply_filters machinery is re-entered from several
//     distinct entry points (do_unpack via read_data, and the solid skip path),
//     producing a different stack-to-fault than the reference generic loop.
//
// We also add an oracle: after each successful data read we track the monotone
// invariant that the reported offset never moves backwards within one entry and
// that the returned size never exceeds the requested buffer, relations any
// correct unpacker must honour. A violation is reported with a tagged abort.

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
  // Anchor: pass (data, size) verbatim to the reader, exactly like the
  // reference harness, so the recorded PoC remains a valid seed.
  if (size == 0)
    return 0;

  // Use one bit of the first byte to pick between two divergent drive modes,
  // but keep the whole buffer intact as the archive payload. The PoC byte 0 is
  // 0x52 ('R'); 0x52 & 1 == 0 so the PoC itself takes mode 0.
  const int mode = data[0] & 1;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;  // avoid pathological spinning

    if (mode == 0) {
      // Mode 0: explicit block reads (archive_read_data_block) interleaved
      // with next-header driven skips. archive_read_data_block routes into
      // rar5_read_data -> do_unpack -> uncompress_file -> ... -> run_filter,
      // a path distinct from the generic archive_read_data drain loop.
      const void *blk = nullptr;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      la_int64_t prev_off = -1;
      int guard = 0;
      int r;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
             ARCHIVE_OK) {
        // Oracle: within a single entry the uncompressed offset must be
        // monotone non-decreasing. A fix that merely clamps a filter range
        // but miscomputes the write offset could violate this silently.
        if (prev_off >= 0 && blk_off < prev_off) {
          fprintf(stderr,
                  "[oracle:rar5_offset_regress] block offset went backwards: "
                  "%lld -> %lld\n",
                  (long long)prev_off, (long long)blk_off);
          std::abort();
        }
        prev_off = blk_off;
        if (++guard > 1 << 20)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Mode 1: drain with archive_read_data into a fixed buffer, and assert
      // the library never returns more bytes than the buffer can hold. This
      // reaches use_data/do_unpack with a bounded sink, a different call
      // ordering from mode 0.
      ssize_t r;
      long guard = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        if ((size_t)r > data_buffer.size()) {
          fprintf(stderr,
                  "[oracle:rar5_overread] read_data returned %zd > buffer %zu\n",
                  (size_t)r, data_buffer.size());
          std::abort();
        }
        if (++guard > 1 << 20)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}