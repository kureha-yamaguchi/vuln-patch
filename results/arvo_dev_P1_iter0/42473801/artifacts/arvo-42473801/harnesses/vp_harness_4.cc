#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-exploration harness for the RAR5 run_e8e9_filter /
// circular_memcpy heap-buffer-overflow.
//
// Root cause: run_filter() allocates rar->cstate.filtered_buf with
// malloc(flt->block_length), then run_e8e9_filter()/circular_memcpy()
// copies  [solid_offset+block_start, solid_offset+block_start+block_length)
// out of the *window* buffer into filtered_buf.  The filter's block_start /
// block_length come straight from the compressed stream and are never
// validated against the window size or filtered_buf size, so circular_memcpy
// reads (and run_filter later writes through write_filter_data) beyond the
// buffers.
//
// The already-covered path reaches the fault via rar5_read_data_skip()
// inside process_base_block() (i.e. the implicit skip of leftover data when
// the NEXT header is being parsed).  To add new evidence we drive the SAME
// input shape through a DIFFERENT entry sequence into the same region:
//
//   * We explicitly call archive_read_data() / archive_read_data_block()
//     for every header we see, so the filters are applied via the
//     do_unpack() -> uncompress_file() path rather than the skip path.
//   * We interleave archive_read_data_skip() so re-entrant / repeated
//     application of the solid-window state is exercised.
//
// Additionally we install an oracle: for any correctly-behaving reader the
// number of bytes produced by a single archive_read_data() call must never
// exceed the file's declared uncompressed size.  Because the filtered_buf
// overflow corrupts last_write_ptr / block_length accounting, a mismatch
// here is a logic violation no sanitizer reports.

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
  // Keep the reference harness's bytes-to-API mapping intact so the recorded
  // PoC stays a valid seed: the whole (data,size) is the archive image.
  if (size == 0)
    return 0;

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

  // A page-sized sink buffer for the archive_read_data() calls.
  std::vector<uint8_t> sink((size_t)getpagesize(), 0);

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  // Drive the same parsed state through a different call sequence than the
  // already-covered skip-on-next-header path.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)  // guard against pathological loops
      break;

    // Declared uncompressed size for this entry (if known).  Used by oracle.
    la_int64_t declared = archive_entry_size_is_set(entry)
                              ? archive_entry_size(entry)
                              : -1;

    // Alternate between two different data-consuming routes for successive
    // entries so the stack into apply_filters()/run_filter() varies:
    //   route 0: block API (archive_read_data_block -> rar5_read_data)
    //   route 1: byte API  (archive_read_data       -> rar5_read_data)
    int route = header_count & 1;

    la_int64_t total_produced = 0;

    if (route == 0) {
      const void *blk = nullptr;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int r;
      int guard = 0;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
             ARCHIVE_OK) {
        total_produced += (la_int64_t)blk_sz;

        // [oracle:rar5_filtered_overrun] A single decode pass must never
        // emit more bytes than the entry's declared uncompressed size.
        // run_e8e9_filter corrupts write accounting on overrun; this catches
        // a fix that merely silences the sanitizer symptom.
        if (declared >= 0 && total_produced > declared) {
          fprintf(stderr,
                  "[oracle:rar5_filtered_overrun] produced %lld bytes > "
                  "declared size %lld\n",
                  (long long)total_produced, (long long)declared);
          std::abort();
        }

        if (++guard > 1 << 20)
          break;
      }
      (void)r;
    } else {
      ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
        total_produced += (la_int64_t)r;

        if (declared >= 0 && total_produced > declared) {
          fprintf(stderr,
                  "[oracle:rar5_filtered_overrun] produced %lld bytes > "
                  "declared size %lld\n",
                  (long long)total_produced, (long long)declared);
          std::abort();
        }

        if (++guard > 1 << 20)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }

    // Re-entrant use: explicitly skip whatever remains, exercising the solid
    // window state through yet another route before the next header.
    (void)archive_read_data_skip(a);
  }

  archive_read_free(a);
  return 0;
}