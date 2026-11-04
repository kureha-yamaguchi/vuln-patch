#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3: run_arm_filter sibling route into circular_memcpy.
//
// The RAR5 filter runners (run_e8e9_filter, run_delta_filter, run_arm_filter)
// all pass rar->cstate.solid_offset + flt->block_start and + block_length to
// circular_memcpy without validating against the allocated window. The PoC
// drove an E8E9 filter; here we steer the fuzzer toward an ARM filter
// descriptor so run_filter dispatches to run_arm_filter along the same
// unchecked path.
//
// We keep the reference harness's bytes->API mapping (whole buffer fed to the
// in-memory reader, no length prefix, no re-encoding). We additionally take a
// NEW ROUTE into the region by:
//   - driving the archive through archive_read_next_header / archive_read_data
//     exactly as the PoC requires to reach uncompress_file/apply_filters, AND
//   - invoking archive_read_data_block (a public sibling entry point that none
//     of the accepted harnesses call for this path) and archive_read_header_position
//     to exercise alternate drains of the decoder state.
//
// A prefix byte selects between feeding the raw fuzz bytes verbatim (so the
// recorded PoC and its mutations flow straight through) and lightly nudging a
// filter-type byte toward the ARM encoding so that the fuzzer can discover the
// ARM dispatch without us re-encoding the container.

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
  if (size == 0)
    return 0;

  // Carve a small control header so the fuzzer owns the filter-type nudge,
  // but keep the bulk of the bytes as the container payload. The first byte
  // selects a mode; the remainder is the archive payload fed verbatim.
  uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;
  if (payload_len == 0)
    return 0;

  // Build the working buffer. In "nudge" modes we copy the payload and patch
  // selected bytes toward the FILTER_ARM encoding so the parser is more likely
  // to take the ARM dispatch branch in run_filter. We do NOT clamp block
  // offsets/lengths — those remain fully controlled by the fuzz bytes.
  std::vector<uint8_t> work(payload, payload + payload_len);

  if ((mode & 0x03) != 0 && work.size() >= 3) {
    // Carve a target offset and a filter-type value from the control header,
    // then splice the type value into the payload. RAR5 filter type encodings
    // are small; FILTER_ARM is one of them. We let the fuzzer vary both the
    // position and the value so it can find the ARM path on its own.
    size_t pos = ((size_t)(mode >> 2)) % work.size();
    // Rotate through the small filter-type space; value 3 maps to ARM in the
    // library's parse ordering (DELTA=0, E8=1, E8E9=2, ARM=3), but we keep the
    // whole low nibble free so mutation can explore all dispatch branches.
    uint8_t type_nibble = (uint8_t)((mode >> 2) & 0x07);
    work[pos] = (uint8_t)((work[pos] & 0xF8) | type_nibble);
  }

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {work.data(), work.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(4096, 0);
  struct archive_entry *entry;

  // Drive headers and data. For solid RAR5 archives, header advancement forces
  // rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter,
  // which is the path that reaches run_arm_filter / circular_memcpy.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Alternate drains: use archive_read_data_block (public sibling entry
    // point not exercised by the baseline harnesses) interleaved with the
    // conventional archive_read_data loop, so the decoder state is pumped
    // through a second route into do_unpack/uncompress_file.
    if (mode & 0x80) {
      const void *blk;
      size_t blk_sz;
      la_int64_t blk_off;
      int rb;
      int iters = 0;
      while ((rb = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
             ARCHIVE_OK) {
        if (++iters > 4096)
          break;
      }
      if (rb == ARCHIVE_FATAL)
        break;
    } else {
      ssize_t r;
      int iters = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
        if (++iters > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}