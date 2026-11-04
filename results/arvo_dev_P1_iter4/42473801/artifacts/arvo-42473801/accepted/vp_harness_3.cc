#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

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

// Drive one archive pass. mode selects which uncovered public entry points are
// used to pull data through uncompress_file -> apply_filters -> run_filter ->
// run_arm_filter (and the whole rar5 filter chain).
void drive(const uint8_t *buf, size_t len, int mode) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {buf, len};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (mode == 0) {
      // Reference-style data pull.
      ssize_t r;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
    } else if (mode == 1) {
      // NEW ROUTE: pull data through archive_read_data_block(), an uncovered
      // public entry point. It funnels into the same rar5_read_data ->
      // uncompress_file -> apply_filters -> run_filter chain but via a distinct
      // virtual dispatch, so the ARM / E8E9 / DELTA filter runners are reached
      // along a path no accepted harness has driven.
      const void *db;
      size_t ds;
      la_int64_t off;
      int rr;
      while ((rr = archive_read_data_block(a, &db, &ds, &off)) == ARCHIVE_OK)
        ;
      if (rr == ARCHIVE_FATAL)
        break;
    } else {
      // NEW ROUTE: use archive_read_data_skip() (uncovered) directly on each
      // header. For solid RAR5 archives this forces the extract-and-dispose
      // path in rar5_read_data_skip, running filters while skipping - another
      // way into run_filter/run_arm_filter.
      if (archive_read_data_skip(a) == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- ANCHOR ----
  // Feed the raw (data, size) to the API exactly as the reference harness does
  // (whole buffer via reader_callback, no prefix consumed, no re-encoding).
  // This preserves the recorded PoC's byte-to-API mapping so the seed still
  // reaches the rar5 filter chain unchanged.
  drive(data, size, 0);

  // ---- EXPLORE: uncovered public entry points on the same bytes ----
  // Re-run the identical input through archive_read_data_block() and
  // archive_read_data_skip(), which no accepted harness calls. These open
  // distinct routes into rar5_read_data / uncompress_file / apply_filters /
  // run_filter, exercising run_arm_filter (FILTER_ARM dispatch) with the same
  // unvalidated flt->block_start / flt->block_length against the window.
  drive(data, size, 1);
  drive(data, size, 2);

  // ---- EXPLORE: ARM-filter variant spliced from the fuzz bytes ----
  // Build a RAR5 container that starts with the fixed magic so the library is
  // immediately inside the rar5 dialect, then append the fuzz bytes so the
  // mutator owns the filter type and the block_start / block_length varints.
  // We do NOT clamp those fields - they are left fully fuzzer-controlled so a
  // FILTER_ARM descriptor can present oversized offsets against the window.
  {
    static const uint8_t rar5_magic[8] = {
        0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

    std::vector<uint8_t> variant;
    variant.reserve(sizeof(rar5_magic) + size);
    variant.insert(variant.end(), rar5_magic, rar5_magic + sizeof(rar5_magic));

    // Splice the fuzz payload after the magic. The byte that selects the filter
    // type inside a file-header filter descriptor is thus directly derived from
    // the fuzz input, letting mutations steer the dispatch toward FILTER_ARM.
    variant.insert(variant.end(), data, data + size);

    drive(variant.data(), variant.size(), 2);
    drive(variant.data(), variant.size(), 0);
  }

  return 0;
}