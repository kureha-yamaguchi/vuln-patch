#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug probe for the rar5 filter / circular_memcpy region.
//
// Root cause: run_e8e9_filter (and its siblings run_delta_filter /
// run_arm_filter) trust flt->block_start and flt->block_length relative to
// the window buffer that init_unpack() allocated. circular_memcpy copies
// [solid_offset + block_start, solid_offset + block_start + block_length)
// out of window_buf without validating that the range stays inside the
// allocated window — a heap-buffer-overflow READ.
//
// The already-covered path reaches this via rar5_read_data_skip during
// header processing (process_base_block -> rar5_read_data_skip). This
// harness drives the SAME parsed state through a DIFFERENT public call
// sequence: it interleaves archive_read_next_header with explicit
// archive_read_data / archive_read_data_block calls (the data extraction
// entry points, which route do_unpack -> uncompress_file -> apply_filters),
// rather than relying only on the skip path. It also re-enters the parser
// multiple times to exercise re-entrant/solid-archive state.
//
// Oracle: libarchive promises that a successful archive_read_data call never
// reports a read offset or size beyond the entry's declared uncompressed
// size. If the filter machinery mis-sizes the produced window data, the
// reported (offset+size) can exceed the entry size even when no sanitizer
// trips — that disagreement is reported as [oracle:rar5_data_overrun].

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
  // Keep the reference harness's bytes-to-API mapping exactly: the whole
  // input is handed to the reader callback as a single block. No length
  // prefix, no re-encoding, so the recorded PoC remains a valid seed.
  struct archive *a = archive_read_new();
  if (a == nullptr)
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

  // Iterate headers, but for each entry drive BOTH the block-level data
  // extraction API and the buffered extraction API, which exercise
  // do_unpack / uncompress_file / apply_filters / run_filter /
  // run_e8e9_filter via a different call order than the skip path.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    int64_t declared_size = -1;
    if (archive_entry_size_is_set(entry))
      declared_size = archive_entry_size(entry);

    // First, use the block-oriented data entry point (archive_read_data_block)
    // which hands back library-owned buffers and reports offsets directly.
    for (int iter = 0; iter < 4096; ++iter) {
      const void *block = nullptr;
      size_t block_size = 0;
      int64_t block_offset = 0;
      int r = archive_read_data_block(a, &block, &block_size, &block_offset);
      if (r == ARCHIVE_EOF || r < ARCHIVE_WARN)
        break;
      if (r != ARCHIVE_OK && r != ARCHIVE_WARN)
        break;

      // Oracle: a correct unpacker must never report data beyond the
      // declared uncompressed size of the entry. If it does, the filter
      // window arithmetic (the same arithmetic circular_memcpy trusts)
      // produced a bogus range.
      if (declared_size >= 0 && block_size > 0) {
        if (block_offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5_data_overrun] negative data offset %lld\n",
                  (long long)block_offset);
          std::abort();
        }
        // block_offset + block_size must not exceed declared size.
        if ((uint64_t)block_offset + (uint64_t)block_size >
            (uint64_t)declared_size) {
          fprintf(stderr,
                  "[oracle:rar5_data_overrun] data end %llu exceeds declared "
                  "entry size %lld\n",
                  (unsigned long long)((uint64_t)block_offset +
                                       (uint64_t)block_size),
                  (long long)declared_size);
          std::abort();
        }
      }
    }
  }

  archive_read_free(a);

  // Second pass: re-open the SAME input and drive the buffered
  // archive_read_data() path in a tight loop, which is the standard way to
  // force do_unpack -> uncompress_file -> apply_filters on every entry,
  // including solid-archive state where rar5_read_data_skip extracts rather
  // than skips. A distinct call order to the same region.
  struct archive *a2 = archive_read_new();
  if (a2 == nullptr)
    return 0;

  archive_read_support_filter_all(a2);
  archive_read_support_format_all(a2);

  Buffer buffer2 = {data, size};
  if (archive_read_open(a2, &buffer2, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a2);
    return 0;
  }

  static const size_t kBufSize = 4096;
  uint8_t sink[kBufSize];

  struct archive_entry *entry2 = nullptr;
  int hc2 = 0;
  while (archive_read_next_header(a2, &entry2) == ARCHIVE_OK) {
    if (++hc2 > 64)
      break;

    int64_t declared_size = -1;
    if (archive_entry_size_is_set(entry2))
      declared_size = archive_entry_size(entry2);

    int64_t total_read = 0;
    ssize_t r;
    int iters = 0;
    while ((r = archive_read_data(a2, sink, sizeof(sink))) > 0) {
      total_read += r;

      // Oracle: total bytes extracted for an entry must not exceed the
      // declared uncompressed size. The filter region's block_length math
      // feeds this count; an overrun here means the same assumption
      // circular_memcpy relies on was violated without tripping ASan.
      if (declared_size >= 0 && total_read > declared_size) {
        fprintf(stderr,
                "[oracle:rar5_data_overrun] extracted %lld bytes exceeds "
                "declared entry size %lld\n",
                (long long)total_read, (long long)declared_size);
        std::abort();
      }

      if (++iters > 100000)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a2);
  return 0;
}