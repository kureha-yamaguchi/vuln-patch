#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback that serves the whole buffer in one shot and then EOF,
// matching the reference harness's bytes-to-API mapping exactly so the
// recorded PoC remains a valid seed.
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

// Drive one full read pass over the input. 'skip_data' controls whether we
// consume the entry bodies via archive_read_data (the reference path) or
// instead rely on archive_read_next_header to internally skip them
// (rar5_read_data_skip path). Both paths funnel into
// do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter
// -> circular_memcpy for solid RAR5 archives, but via different call orders.
int run_pass(const uint8_t *data, size_t size, int skip_data) {
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = NULL;

  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Oracle: a valid archive entry's reported size must be non-negative.
    // A correct unpacker never reports a negative size for an entry that
    // was accepted. This catches integer-wraparound sibling bugs in the
    // size/offset bookkeeping that feeds block_start / block_length (the
    // same arithmetic that sizes circular_memcpy's copy).
    if (archive_entry_size_is_set(entry)) {
      la_int64_t sz = archive_entry_size(entry);
      if (sz < 0) {
        fprintf(stderr,
                "[oracle:negative_entry_size] entry reports negative "
                "size %lld\n",
                (long long)sz);
        std::abort();
      }
    }

    if (++header_count > 4096) {
      // Guard against pathological header loops; not a bug, just bail.
      break;
    }

    if (skip_data) {
      // Do NOT read the data; let the next archive_read_next_header()
      // trigger the internal skip path (rar5_read_data_skip), which for
      // solid archives still extracts+filters the stream. This is the exact
      // call order in the original crash stack
      // (process_base_block -> rar5_read_data_skip).
      continue;
    }

    ssize_t r;
    la_int64_t total = 0;
    int iter = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      total += r;
      // Oracle: a single read must never claim to have produced more bytes
      // than the destination buffer could hold. Any correct implementation
      // respects the caller's buffer size.
      if ((size_t)r > data_buffer.size()) {
        fprintf(stderr,
                "[oracle:overlong_read] archive_read_data returned %zd for a "
                "%zu-byte buffer\n",
                r, data_buffer.size());
        std::abort();
      }
      if (++iter > 100000)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
    (void)total;
  }

  archive_read_free(a);
  return 0;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Use the very first byte (a mutation-steerable selector) to choose which
  // read-ordering we exercise, but always pass the FULL (data, size) payload
  // to the API with the same construction as the reference harness so the
  // recorded PoC stays a direct seed. We keep byte 0 as part of the payload
  // too (the PoC's leading bytes are meaningful), so we only inspect it.
  //
  // Mode 0: read all data (reference-style path through do_unpack ->
  //         uncompress_file for the active file).
  // Mode 1: skip data between headers (process_base_block ->
  //         rar5_read_data_skip -> rar5_read_data path, the crash stack).
  // Mode 2: a second full pass on a fresh archive after the first, to
  //         exercise re-entrant/solid-window reinitialisation state.
  unsigned mode = data[0] & 0x03u;

  if (mode == 1) {
    run_pass(data, size, /*skip_data=*/1);
  } else if (mode == 2) {
    run_pass(data, size, /*skip_data=*/0);
    run_pass(data, size, /*skip_data=*/1);
  } else {
    run_pass(data, size, /*skip_data=*/0);
  }

  return 0;
}