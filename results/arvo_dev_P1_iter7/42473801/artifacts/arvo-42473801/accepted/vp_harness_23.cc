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
  size_t pos;
};

// Low-level read callback: hand over the remaining buffer in one shot.
ssize_t h5_read(struct archive *a, void *client_data, const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  *block = b->buf + b->pos;
  ssize_t n = static_cast<ssize_t>(b->len - b->pos);
  b->pos = b->len;
  return n;
}

int64_t h5_skip(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (request < 0) return 0;
  int64_t avail = static_cast<int64_t>(b->len - b->pos);
  if (request > avail) request = avail;
  b->pos += static_cast<size_t>(request);
  return request;
}

int h5_open(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

int h5_close(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // ANCHOR: the PoC is a solid RAR5 archive. Keep the bytes-to-API mapping
  // identical to the reference harness (raw (data,size), no re-encoding), so
  // the recorded PoC remains a valid seed. We only change the ROUTE: we drive
  // the input through the explicit low-level callback API + archive_read_open1,
  // register ONLY the rar5 format, and iterate with archive_read_data_skip to
  // force the solid-archive extract-while-skipping path through
  // rar5_read_data_skip -> rar5_read_data -> uncompress_file ->
  // do_uncompress_file -> apply_filters (H5).
  //
  // The fuzzer owns the whole range: the rar5 filter block_start/block_length
  // fields and the solid_offset-influencing sizes are all carved from the
  // mutated input, never clamped here.

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // NEW ROUTE: only the rar5 format handler, reached via the explicit
  // callback-registration entry points rather than archive_read_open_memory /
  // archive_read_support_format_all.
  if (archive_read_support_format_rar5(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }
  archive_read_support_filter_none(a);

  Buffer buffer = {data, size, 0};

  // Wire up the low-level callbacks individually -- a call sequence no
  // accepted harness uses.
  archive_read_set_callback_data(a, &buffer);
  archive_read_set_open_callback(a, h5_open);
  archive_read_set_read_callback(a, h5_read);
  archive_read_set_skip_callback(a, h5_skip);
  archive_read_set_close_callback(a, h5_close);

  if (archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int hdr_count = 0;

  // Walk every header. For each one we query the declared unpacked size
  // BEFORE consuming data, then drain the entry's data. The transition from
  // one header to the next implicitly invokes archive_read_data_skip inside
  // _archive_read_next_header2 when we leave data unconsumed -- which for a
  // solid archive drives rar5_read_data_skip's extract-and-dispose path. We
  // also explicitly skip after reading to exercise the skip entry point.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++hdr_count > 4096)  // keep per-input work bounded
      break;

    int64_t declared_size = -1;
    int size_known = archive_entry_size_is_set(entry);
    if (size_known)
      declared_size = archive_entry_size(entry);

    // Read out the data for this entry, counting bytes actually produced.
    // This takes rar5 through do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter,
    // the filter-application region under analysis (H5).
    int64_t produced = 0;
    const void *block = nullptr;
    size_t block_len = 0;
    int64_t block_off = 0;
    int r;
    int iters = 0;
    while ((r = archive_read_data_block(a, &block, &block_len, &block_off)) ==
           ARCHIVE_OK) {
      produced += static_cast<int64_t>(block_len);
      if (++iters > 1 << 20)
        break;
      if (produced > (int64_t)1 << 34)  // runaway guard
        break;
    }

    // ORACLE: a correctly-behaving extractor must never emit more decoded
    // bytes for an entry than the entry's own declared unpacked size. If the
    // filter range (solid_offset + block_start + block_length) wrongly reaches
    // past what the window legitimately holds, the amount of data pushed to
    // the consumer can exceed the declared size. This relation is true for any
    // correct implementation and is checked by no sanitizer; it catches a fix
    // that merely suppresses the OOB read symptom while still trusting the
    // file-controlled filter range.
    if (size_known && declared_size >= 0 && produced > declared_size) {
      fprintf(stderr,
              "[oracle:rar5_produced_exceeds_declared] produced=%lld "
              "declared=%lld header=%d\n",
              (long long)produced, (long long)declared_size, hdr_count);
      std::abort();
    }

    // Explicitly skip any remaining data for this entry through the public
    // skip API (forces the solid extract-while-skipping route again on the
    // next header transition too).
    archive_read_data_skip(a);
  }

  archive_read_free(a);
  return 0;
}