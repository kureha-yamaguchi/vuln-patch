#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9/filter circular_memcpy heap overflow.
//
// Root cause: run_filter() allocates rar->cstate.filtered_buf with
//   malloc(flt->block_length), but run_e8e9_filter()/run_delta_filter()/
//   run_arm_filter() then circular_memcpy() a window range
//   [solid_offset+block_start, solid_offset+block_start+block_length) into it
//   and subsequently read_filter_data()/write_filter_data() index into both
//   buffers using window_mask / block_length-derived offsets. If block_start,
//   block_length, solid_offset or window_mask are attacker-controlled into an
//   inconsistent state, the copy and the filter loop read/write out of bounds.
//
// The reference harness drives the generic archive_read_next_header/
// archive_read_data loop. This harness keeps the exact same bytes->API mapping
// (an in-memory reader callback fed (data,size) verbatim, no re-encoding), so
// the recorded PoC remains a valid seed, but then EXPLORES around the anchor:
//   - exercises rar5_read_data_skip via the header-advance skip path
//     (process_base_block -> rar5_read_data_skip -> ... -> run_filter) by
//     *not* draining data for some entries, then calling next_header again;
//   - exercises the do_unpack/use_data read path via archive_read_data and
//     archive_read_data_block in interleaved order;
//   - repeatedly re-enters the reader to drive solid-archive recursion
//     (the solid branch of rar5_read_data_skip extracts rather than skips,
//      pushing the inconsistent filter state through run_filter again).
//
// Any of these reaching circular_memcpy along a path the fix did not harden
// yields a sibling finding; the generic loop's single drain-everything order
// is deliberately avoided.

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

// Drive one fully-configured archive through a particular read strategy.
// strategy selects the order/mix of data-consuming calls, so we reach the
// filter path through different last_write_ptr / skip_mode states.
void run_strategy(const uint8_t *data, size_t size, int strategy) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096) break;  // bound re-entrancy

    switch (strategy & 3) {
      case 0: {
        // Classic drain (matches reference) — keeps the anchor PoC valid.
        ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL) { archive_read_free(a); return; }
        break;
      }
      case 1: {
        // Do NOT drain: force the next archive_read_next_header to invoke
        // rar5_read_data_skip on leftover bytes, which in solid archives
        // re-extracts through run_filter (sibling path into circular_memcpy).
        break;
      }
      case 2: {
        // Partial drain: one short read then advance, leaving residual data
        // for the skip path with a non-zero last_write_ptr.
        ssize_t r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size());
        if (r == ARCHIVE_FATAL) { archive_read_free(a); return; }
        break;
      }
      case 3: {
        // Use the block API, which goes through use_data/do_unpack with
        // caller-visible offsets; alternate with explicit skip.
        const void *b = nullptr;
        size_t bs = 0;
        la_int64_t off = 0;
        int rr = archive_read_data_block(a, &b, &bs, &off);
        if (rr == ARCHIVE_FATAL) { archive_read_free(a); return; }
        archive_read_data_skip(a);
        break;
      }
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Anchor: run the recorded-PoC-compatible drain path first so the seed
  // reproduces its state transitions exactly.
  run_strategy(data, size, 0);

  // Explore: same bytes, different consumption orders to reach the filter /
  // circular_memcpy code along skip / block / re-entrant paths the generic
  // target never drives.
  run_strategy(data, size, 1);
  run_strategy(data, size, 2);
  run_strategy(data, size, 3);

  return 0;
}