// libarchive_fuzzer.cc
//
// Variant-analysis harness for the RAR5 run_e8e9_filter / circular_memcpy
// heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report): run_filter() allocates
// rar->cstate.filtered_buf with malloc(flt->block_length), but
// run_e8e9_filter() then calls circular_memcpy() copying a window range of
// (solid_offset + block_start) .. (solid_offset + block_start + block_length)
// into filtered_buf *and* subsequently indexes window_buf[... & window_mask].
// The filter descriptor's block_start / block_length are attacker-controlled
// and are not validated against the actual size of the decompressed window
// (window_buf / window_mask) nor against the filtered_buf allocation. When
// block_start/block_length push the read region past the end of the window
// allocation, circular_memcpy reads out of bounds.
//
// The already-covered crash walks the standard path:
//   read_next_header -> process_base_block -> rar5_read_data_skip
//   -> rar5_read_data -> ... -> run_filter -> run_e8e9_filter -> circular_memcpy
// (i.e. filters applied while *skipping* data of a solid archive).
//
// This harness drives the SAME input shape through a DIFFERENT call sequence
// into the same region: instead of relying on the implicit skip triggered by
// the next read_next_header (which the reference harness and the original PoC
// use), we explicitly interleave archive_read_data_block() calls and an
// explicit archive_read_data_skip() between header reads. This routes the
// filter machinery through use_data()/do_unpack() via rar5_read_data along the
// archive_read_data_block virtual entry point and via the explicit skip entry
// point, giving a different stack into run_filter / run_e8e9_filter /
// circular_memcpy than the recorded path.
//
// It also adds a metamorphic / invariant oracle on the decoded data stream:
// the sum of bytes returned by archive_read_data_block for a single entry must
// never exceed the entry size advertised by archive_entry_size() (when that
// size is known and the stream reports no error). A correct unpacker cannot
// hand back more decompressed+filtered bytes than the file claims to hold; a
// fix that merely clamps the OOB memcpy but still lets the filter emit a
// wrong-length buffer would be caught here where no sanitizer fires.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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
  ssize_t len = static_cast<ssize_t>(buffer->len);
  buffer->len = 0;
  return len;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the entire (data, size)
  // is fed verbatim as the archive contents through the single-shot reader
  // callback. No length prefix, no re-encoding -> the recorded PoC remains a
  // valid seed.
  if (size == 0)
    return 0;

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

  struct archive_entry *entry = nullptr;

  // Bound the number of entries/iterations to avoid pathological loops.
  int header_count = 0;
  const int kMaxHeaders = 64;

  for (;;) {
    if (header_count++ >= kMaxHeaders)
      break;

    int hret = archive_read_next_header(a, &entry);
    if (hret != ARCHIVE_OK && hret != ARCHIVE_WARN)
      break;

    // Advertised uncompressed size for this entry, if known.
    la_int64_t entry_size = -1;
    if (archive_entry_size_is_set(entry))
      entry_size = archive_entry_size(entry);

    // Alternate the extraction path based on a byte of the input so the
    // fuzzer can explore both entry points into the filter/unpack region:
    //   - archive_read_data_block()  (virtual data-block entry -> rar5_read_data)
    //   - explicit archive_read_data_skip() (-> rar5_read_data_skip -> ...)
    // Different from the reference harness which only uses archive_read_data().
    unsigned char mode = data[header_count % size];

    if (mode & 1) {
      // Path A: pull decompressed+filtered data block-by-block. This drives
      // use_data()/do_unpack()->uncompress_file()->apply_filters()->run_filter
      // ->run_e8e9_filter->circular_memcpy through the data-block entry point.
      la_int64_t total = 0;
      int block_iters = 0;
      const int kMaxBlocks = 4096;
      for (;;) {
        if (block_iters++ >= kMaxBlocks)
          break;

        const void *buff = nullptr;
        size_t blen = 0;
        la_int64_t boff = 0;
        int r = archive_read_data_block(a, &buff, &blen, &boff);
        if (r == ARCHIVE_EOF)
          break;
        if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
          break;

        // Touch the returned bytes so ASan observes any OOB the library
        // handed back to us (in addition to internal reads).
        if (buff && blen) {
          const volatile uint8_t *p = reinterpret_cast<const uint8_t *>(buff);
          volatile uint8_t sink = 0;
          sink ^= p[0];
          sink ^= p[blen - 1];
          (void)sink;
        }

        total += static_cast<la_int64_t>(blen);

        // ---- Oracle -------------------------------------------------------
        // A correct unpacker cannot emit more bytes for an entry than the
        // entry's declared uncompressed size. If a fix clamps the OOB memcpy
        // but the filter still produces an over-length output buffer, this
        // fires where no sanitizer would.
        if (entry_size >= 0 && total > entry_size) {
          fprintf(stderr,
                  "[oracle:rar5_filter_overread] emitted %lld bytes > "
                  "declared entry size %lld\n",
                  static_cast<long long>(total),
                  static_cast<long long>(entry_size));
          std::abort();
        }
        // ------------------------------------------------------------------
      }
    } else {
      // Path B: explicitly skip the entry's data. For solid RAR5 archives
      // rar5_read_data_skip() actually extracts (and thus runs filters) in
      // "skip mode", reaching run_filter/run_e8e9_filter/circular_memcpy via
      // a different call chain (archive_read_data_skip -> rar5_read_data_skip).
      int sret = archive_read_data_skip(a);
      if (sret != ARCHIVE_OK && sret != ARCHIVE_WARN)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}