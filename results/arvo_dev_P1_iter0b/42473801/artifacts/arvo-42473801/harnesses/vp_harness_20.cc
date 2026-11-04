// Sibling-bug harness for the RAR5 run_e8e9_filter / circular_memcpy
// heap-buffer-overflow in libarchive.
//
// Root cause: run_filter() allocates rar->cstate.filtered_buf with
// malloc(flt->block_length), but run_e8e9_filter() (via circular_memcpy and
// via write_filter_data / read_filter_data) reads/writes positions derived
// from solid_offset + block_start + block_length against the *window_buf*
// (sized by init_unpack to window_size) and against *filtered_buf* (sized by
// block_length). The assumption that these filter-geometry fields are
// consistent with the two buffer sizes is never validated — so any filter
// whose declared geometry overruns either buffer is a sibling.
//
// Instead of re-walking the exact PoC path (next_header -> read_data_skip ->
// uncompress), this harness drives the SAME input bytes through a DIFFERENT
// public call sequence of the touched region:
//   - explicitly register ONLY the rar5 format (so the parser can't be
//     out-competed by another format bid),
//   - alternate archive_read_data_block() and archive_read_data() across
//     entries, and
//   - re-open the same bytes a second time with a different read-data cadence.
// This reaches do_unpack / uncompress_file / apply_filters / run_filter along
// a stack whose caller chain differs from the recorded skip-mode PoC path.
//
// It also adds a metamorphic oracle that no sanitizer performs: the amount of
// data the library claims to produce for an entry must never exceed the
// entry's declared size when the library itself reports success — a relation
// true of any correct unpacker. A fix that merely clamps the memcpy but still
// lets the filter emit more bytes than the entry can hold would be caught
// here even if ASan stays quiet.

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

// Drive one archive instance over the same bytes, reading data blocks.
// 'mode' selects the data-consuming API so successive passes exercise
// different call cadences into do_unpack / uncompress_file.
void run_pass(const uint8_t *data, size_t size, int mode) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return;

  // Register ONLY rar5 so the rar5 parser owns this input and we always
  // route into the touched region when the bytes are rar5-shaped.
  archive_read_support_format_rar5(a);
  // Also allow filters so compressed containers still work; harmless for raw.
  archive_read_support_filter_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry = nullptr;
  int header_rounds = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK &&
         header_rounds++ < 64) {
    const int64_t declared_size = archive_entry_size_is_set(entry)
                                      ? archive_entry_size(entry)
                                      : -1;
    int64_t produced = 0;

    if ((header_rounds & 1) == 0 || mode == 2) {
      // Block API path: archive_read_data_block -> rar5_read_data via
      // the virtual layer.
      const void *b = nullptr;
      size_t bs = 0;
      la_int64_t off = 0;
      int r;
      int iter = 0;
      while ((r = archive_read_data_block(a, &b, &bs, &off)) == ARCHIVE_OK) {
        produced += static_cast<int64_t>(bs);
        if (++iter > 4096)
          break;
      }
      (void)r;
    } else {
      // Buffered API path.
      static uint8_t sink[65536];
      ssize_t r;
      int iter = 0;
      while ((r = archive_read_data(a, sink, sizeof(sink))) > 0) {
        produced += static_cast<int64_t>(r);
        if (++iter > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }

    // [oracle:rar5_produced_le_declared]
    // A correct unpacker never emits more decoded bytes for an entry than the
    // entry's declared uncompressed size. If filter geometry let the unpacker
    // write past the entry bound while the library still reported success,
    // that is a logic sibling of the circular_memcpy overflow even if ASan
    // did not fire (e.g. a fix that clamped the copy but not the emit count).
    if (declared_size >= 0 && produced > declared_size) {
      fprintf(stderr,
              "[oracle:rar5_produced_le_declared] produced=%lld > "
              "declared=%lld\n",
              static_cast<long long>(produced),
              static_cast<long long>(declared_size));
      std::abort();
    }
  }

  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the reference harness's bytes-to-API mapping: pass (data, size)
  // verbatim as the archive stream. No length prefix, no re-encoding — so the
  // recorded PoC stays a valid seed.
  //
  // Pass 1: alternating block/buffer cadence (differs from the skip-mode PoC
  // path, which only ever reaches rar5_read_data via read_data_skip).
  run_pass(data, size, 1);

  // Pass 2: force the block API for every entry, re-entering the parser on the
  // same bytes with a fresh archive context so solid/window state is rebuilt
  // along a second, distinct call ordering.
  run_pass(data, size, 2);

  return 0;
}