#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug probe for the RAR5 filter-range root cause.
//
// ROOT CAUSE (from the crash report): run_e8e9_filter() / circular_memcpy()
// trust that flt->block_start + flt->block_length lies inside the window
// buffer that init_unpack() allocated. A crafted filter descriptor whose
// range exceeds the window leads circular_memcpy() to read past the heap
// allocation. The crash was observed through rar5_read_data_skip() on a
// SOLID archive (the skip path extracts & discards, driving the filter
// engine). run_filter() also allocates filtered_buf of flt->block_length,
// so block_length is both the dst-size and the copy-length.
//
// This harness drives the SAME input shape but through a DIFFERENT API call
// ORDER / entry path than the generic reference harness:
//   - it uses archive_read_data_skip() first (the skip entry into
//     rar5_read_data_skip -> uncompress_file -> apply_filters -> run_filter),
//     then interleaves archive_read_data(), so the stack reaching the filter
//     engine differs from the plain read loop;
//   - it also installs its own skip callback so the streaming behaviour the
//     RAR5 reader sees differs from the one-shot reference reader.
//
// It additionally adds an ORACLE that no sanitizer performs: for every entry
// it checks that the number of bytes the reader claims to have produced never
// exceeds the entry's declared size by more than one block. A filter whose
// block_length/block_start relation is inconsistent with the window will tend
// to make the unpacker "write too many bytes" — a relation that must hold for
// any correct implementation. This can fire where the overflow read happens
// to land in valid heap (no ASAN report) yet the computation is still wrong.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  // Hand out the stream in chunks so the RAR5 reader's read_ahead path is
  // exercised across buffer boundaries (different from the one-shot reader).
  size_t remaining = b->len - b->pos;
  size_t chunk = remaining;
  if (chunk > 64)
    chunk = 64;
  *block = b->buf + b->pos;
  ssize_t out = (ssize_t)chunk;
  b->pos += chunk;
  return out;
}

int64_t skip_callback(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (request < 0)
    request = 0;
  int64_t remaining = (int64_t)(b->len - b->pos);
  if (request > remaining)
    request = remaining;
  b->pos += (size_t)request;
  return request;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size, 0};

  // Install a reader + skip callback via the generic open API. This routes the
  // PoC bytes unchanged (no length prefix, no re-encoding) through a reader
  // that streams in chunks and supports real skipping, so the RAR5 skip path
  // (rar5_read_data_skip) sees different streaming state than the reference.
  archive_read_set_read_callback(a, reader_callback);
  archive_read_set_skip_callback(a, skip_callback);
  archive_read_set_callback_data(a, &buffer);
  if (archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(65536, 0);
  struct archive_entry *entry;

  int header_iters = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_iters > 4096)
      break;

    int64_t declared_size = 0;
    int have_size = archive_entry_size_is_set(entry);
    if (have_size)
      declared_size = archive_entry_size(entry);

    // Mode A: for roughly half the entries, drive the SKIP entry point first
    // (rar5_read_data_skip). On solid archives this extracts-and-discards,
    // pushing the same filter engine through a different stack than read loops.
    // Choose based on a byte of the input so mutations vary the call order.
    uint8_t selector = data[header_iters % size];
    bool skip_first = (selector & 1) != 0;

    if (skip_first) {
      // archive_read_data_skip() -> rar5_read_data_skip() path.
      (void)archive_read_data_skip(a);
      continue;
    }

    // Mode B: streaming read via data blocks, then an explicit skip. This
    // exercises use_data()/do_unpack() and leaves residual bytes that the
    // NEXT header's process_base_block() must skip (re-entrant skip path).
    int64_t total_produced = 0;
    la_ssize_t r;
    int read_iters = 0;
    while ((r = archive_read_data(a, data_buffer.data(),
                                  data_buffer.size())) > 0) {
      total_produced += (int64_t)r;

      // ORACLE: a correct unpacker never produces more bytes for this entry
      // than its declared uncompressed size (allowing for the reader having
      // not finished only shrinks total_produced, never grows it). If a
      // filter with an out-of-range block_length makes the unpacker emit more
      // data than the entry can hold, that is a logic error the overflow READ
      // is a symptom of — catch it even when the read lands in valid heap.
      if (have_size && declared_size >= 0 &&
          total_produced > declared_size + (int64_t)data_buffer.size()) {
        fprintf(stderr,
                "[oracle:rar5-filter-overproduce] produced=%lld declared=%lld\n",
                (long long)total_produced, (long long)declared_size);
        std::abort();
      }

      if (++read_iters > 100000)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}