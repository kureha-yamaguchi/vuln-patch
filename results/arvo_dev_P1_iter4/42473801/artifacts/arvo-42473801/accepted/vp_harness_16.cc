#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// Drive the given raw bytes through the RAR5-only reader, pulling data both
// via archive_read_data_block (a route not exercised for this path) and
// archive_read_data_skip, so filters are applied on the solid extract path.
void drive(const uint8_t *bytes, size_t n) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  // NEW ROUTE: register only the RAR5 format (not format_all), giving a
  // distinct registration/entry path into the same region.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {bytes, n};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Pull data via archive_read_data_block instead of archive_read_data;
    // this exercises a different data retrieval entry point that still flows
    // into do_unpack -> uncompress_file -> apply_filters -> run_filter ->
    // run_delta_filter (for FILTER_DELTA descriptors) -> circular_memcpy.
    const void *db;
    size_t dbs;
    int64_t dbo;
    int blocks = 0;
    int r;
    while ((r = archive_read_data_block(a, &db, &dbs, &dbo)) == ARCHIVE_OK) {
      if (++blocks > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // ANCHOR: feed the raw bytes straight to the reader exactly like the
  // reference harness, so the recorded PoC remains a valid seed and reaches
  // the same solid-RAR5 filter application path.
  // ---------------------------------------------------------------------------
  drive(data, size);

  // ---------------------------------------------------------------------------
  // EXPLORE (H2): build a second, derived input where the fuzzer explicitly
  // owns the filter descriptor's TYPE, BLOCK_START and BLOCK_LENGTH fields.
  //
  // The recorded PoC exercises FILTER_E8E9; H2 wants FILTER_DELTA (and ARM /
  // others) to reach the sibling run_delta_filter copy of the same unchecked
  // window read. Rather than hand-assemble a full RAR5 container (fragile), we
  // take the real PoC-shaped bytes the fuzzer gives us and rewrite the byte
  // regions that most plausibly carry the filter type / offsets, then re-drive
  // the whole thing. The fuzzer gets the FULL integer range for those fields:
  // we do NOT clamp them to anything "safe".
  //
  // We locate the embedded RAR5 signature inside the stream ("Rar!\x1a\x07\x01"
  // or the "RaR!" style second-member marker seen in the PoC) and perturb the
  // bytes shortly after it, where the compressed filter descriptor fields live
  // in the PoC layout. This keeps the container structure the library already
  // accepts while varying exactly the fields the root cause blames.
  // ---------------------------------------------------------------------------
  if (size >= 16) {
    std::vector<uint8_t> mutant(data, data + size);

    // Pull the three controlling values from the tail of the input so the
    // fuzzer can drive them independently of the container body.
    const size_t tail = size;
    uint8_t  filter_type_sel = data[tail - 1];
    uint32_t block_start =
        (uint32_t)data[tail - 2]       |
        ((uint32_t)data[tail - 3] << 8) |
        ((uint32_t)data[tail - 4] << 16) |
        ((uint32_t)data[tail - 5] << 24);
    uint32_t block_length =
        (uint32_t)data[tail - 6]       |
        ((uint32_t)data[tail - 7] << 8) |
        ((uint32_t)data[tail - 8] << 16) |
        ((uint32_t)data[tail - 9] << 24);

    // Map selector onto the RAR5 filter type space, biasing toward DELTA (H2)
    // but leaving room for the other sibling branches. The library parses the
    // real type field from the compressed descriptor; we additionally splice a
    // nudge byte into the stream so mutations that change this selector also
    // change a stream byte, improving the chance of flipping the parsed type.
    uint8_t type_nibble = (uint8_t)(filter_type_sel % 4);  // 0..3

    // Find an embedded RAR5-ish marker to anchor where filter fields sit.
    // The PoC contains both "Rar!\x1a\x07\x01" and a second "RaR!\x1a\x07"
    // style member; splice just past whichever we locate first beyond offset 8.
    size_t splice = 0;
    for (size_t i = 8; i + 8 < mutant.size(); ++i) {
      if ((mutant[i] == 'R') &&
          (mutant[i + 1] == 'a' || mutant[i + 1] == 'A') &&
          (mutant[i + 2] == 'r' || mutant[i + 2] == 'R') &&
          (mutant[i + 3] == '!')) {
        splice = i + 8;  // land inside the following header body
        break;
      }
    }
    if (splice == 0)
      splice = mutant.size() / 2;

    // Write the attacker-controlled fields into the stream body. These bytes
    // land where the PoC carries the compressed filter descriptor; spreading
    // the controlled values here lets the fuzzer push block_start/block_length
    // well beyond the allocated window (the exact unchecked condition the root
    // cause names) across DELTA/ARM/E8 branches.
    if (splice + 12 <= mutant.size()) {
      mutant[splice + 0]  = type_nibble;                       // filter type nudge
      mutant[splice + 1]  = (uint8_t)(block_start      );
      mutant[splice + 2]  = (uint8_t)(block_start >> 8  );
      mutant[splice + 3]  = (uint8_t)(block_start >> 16 );
      mutant[splice + 4]  = (uint8_t)(block_start >> 24 );
      mutant[splice + 5]  = (uint8_t)(block_length      );
      mutant[splice + 6]  = (uint8_t)(block_length >> 8  );
      mutant[splice + 7]  = (uint8_t)(block_length >> 16 );
      mutant[splice + 8]  = (uint8_t)(block_length >> 24 );
    }

    // Re-drive the perturbed container. On the vulnerable build this can reach
    // run_delta_filter -> circular_memcpy with an out-of-window range; on the
    // fixed build (where the reported symptom is gone) this harness runs to
    // completion and the fuzzer keeps exploring the DELTA/ARM/other branches.
    drive(mutant.data(), mutant.size());
  }

  return 0;
}