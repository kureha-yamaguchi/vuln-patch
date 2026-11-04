#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader feeding the whole buffer at once, like the reference harness.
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
  // The PoC is a RAR5 container; we keep the raw bytes-to-API mapping intact
  // (pass (data,size) straight to the reader), so the seeded PoC still drives
  // the parser. We additionally carve a few fields from the tail so the fuzzer
  // owns the FILTER_ARM descriptor's block_start / block_length. We do NOT
  // re-encode the PoC: the carved bytes only *overlay* interior positions that
  // the RAR5 filter parser reads, when the input is large enough to have them.
  //
  // We build a working copy of the input. For sufficiently large inputs we
  // splice attacker-controlled filter-type / block_start / block_length bytes
  // into interior positions of the stream. This keeps the container framing
  // (magic, versions, headers) exactly as the fuzzer produced it while letting
  // the ARM filter branch (flt->type == FILTER_ARM) be selected and fed
  // oversized ranges, exercising run_arm_filter's unchecked window access.

  if (size == 0)
    return 0;

  uint8_t *work = (uint8_t *)malloc(size);
  if (!work)
    return 0;
  memcpy(work, data, size);

  // Carve control fields from the final bytes of the input (does not disturb
  // the leading container framing that makes the RAR5 format dispatch work).
  // These are intentionally given the full fuzzer range (no clamping): the
  // whole point of H2 is to let block_start/block_length violate the window
  // bound assumption that run_arm_filter / circular_memcpy make.
  if (size >= 16) {
    // Compute candidate interior offsets near the middle of the stream where
    // RAR5 compressed-block filter descriptors tend to live. We overlay a
    // filter-type nibble biased toward FILTER_ARM (type value 4 in RAR5's
    // internal enum maps through parse_filter's raw field) and large
    // block_start / block_length dwords.
    size_t mid = size / 2;
    if (mid + 10 < size) {
      // filter type selector byte -> push toward ARM branch
      work[mid] = (uint8_t)(data[size - 1] | 0x04);
      // block_start (little-endian-ish spray from fuzz bytes)
      work[mid + 1] = data[size - 2];
      work[mid + 2] = data[size - 3];
      work[mid + 3] = data[size - 4];
      work[mid + 4] = data[size - 5];
      // block_length (spray, deliberately large / unchecked)
      work[mid + 5] = data[size - 6];
      work[mid + 6] = data[size - 7];
      work[mid + 7] = data[size - 8];
      work[mid + 8] = data[size - 9];
    }
  }

  struct archive *a = archive_read_new();
  if (!a) {
    free(work);
    return 0;
  }

  // NEW ROUTE: restrict to the RAR5 format decoder explicitly rather than the
  // generic _all dispatcher. This exercises archive_read_support_format_rar5
  // as the only registered format, so the parser is entered deterministically.
  archive_read_support_format_rar5(a);

  Buffer buffer = {work, size};

  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    free(work);
    return 0;
  }

  struct archive_entry *entry = NULL;
  int header_count = 0;

  // Drive header iteration. For solid RAR5 archives, reading the NEXT header
  // triggers rar5_read_data_skip on the previous (unconsumed) file, which for
  // a solid archive extracts the block -> do_uncompress_file -> apply_filters
  // -> run_filter -> run_arm_filter (for a FILTER_ARM descriptor). That is the
  // target path into the touched region.
  while (header_count < 64 &&
         archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    header_count++;

    // NEW ROUTE into the region: consume the file body through the block-level
    // data API (archive_read_data_block), a public entry the anchored path
    // ordering does not use. This also reaches do_unpack / uncompress_file /
    // apply_filters for non-skip (real extraction) code paths, giving the
    // FILTER_ARM descriptor another chance to be run via run_filter.
    const void *bbuf = NULL;
    size_t bsize = 0;
    int64_t boff = 0;
    int r;
    int guard = 0;
    while (guard++ < 4096) {
      r = archive_read_data_block(a, &bbuf, &bsize, &boff);
      if (r == ARCHIVE_OK || r == ARCHIVE_WARN) {
        if (bsize == 0)
          break;
        continue;
      }
      break; // ARCHIVE_EOF / ARCHIVE_RETRY / ARCHIVE_FATAL
    }

    // Also explicitly request a skip. For solid archives this forces the
    // extract-and-dispose path (rar5_read_data_skip) which is exactly the PoC
    // route; for our ARM-spliced descriptor it drives run_arm_filter.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  free(work);
  return 0;
}