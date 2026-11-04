#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback feeding the whole buffer at once, then signalling EOF.
struct Buffer {
  const uint8_t *buf;
  size_t len;
  int served;
};

static ssize_t reader_callback(struct archive *a, void *client_data,
                               const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  if (buffer->served) {
    *block = nullptr;
    return 0;
  }
  *block = buffer->buf;
  buffer->served = 1;
  return static_cast<ssize_t>(buffer->len);
}

// Oracle: enforce an invariant on the use_data / rar5_read_data "skip vs read"
// equivalence. The root cause of the reported bug is that the rar5 unpacker
// drives filter machinery (apply_filters -> run_filter -> run_e8e9_filter ->
// circular_memcpy) using filter block_start/block_length offsets that are never
// validated against the actually-available window/unpacked data. The original
// crash was observed on the *skip* path (rar5_read_data_skip, triggered because
// a new header forced skipping of unprocessed solid data). This harness instead
// routes the SAME input shape primarily through the *explicit read* path
// (archive_read_data on each entry) and also through archive_read_data_block,
// so the stack reaching the filter region differs from the already-covered
// skip path.
//
// Metamorphic / oracle component: for any correct implementation, the number of
// bytes a single entry reports available (archive_entry_size, when set) must be
// an upper bound on what archive_read_data can hand back. If the unpacker ever
// hands back more decoded data than the declared entry size while NOT in an
// error state, that indicates the write pointers / block lengths driving the
// filter copy have diverged from the declared file geometry -- the same class
// of offset-vs-size mismatch that underlies the circular_memcpy overflow.

static void run_once(const uint8_t *data, size_t size, int mode) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size, 0};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry;
  int header_ret;
  int entries = 0;

  while ((header_ret = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++entries > 64)
      break;

    // Declared size for the entry, if the format filled it in.
    int size_is_set = archive_entry_size_is_set(entry);
    int64_t declared = size_is_set ? archive_entry_size(entry) : -1;
    int64_t total_delivered = 0;

    if (mode == 0) {
      // Explicit read path: drives do_unpack -> uncompress_file ->
      // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter
      // -> circular_memcpy, but via archive_read_data rather than the skip
      // path that the recorded PoC exercised.
      std::vector<uint8_t> buf(4096, 0);
      ssize_t r;
      int iters = 0;
      while ((r = archive_read_data(a, buf.data(), buf.size())) > 0) {
        total_delivered += r;
        if (++iters > 100000)
          break;
        // [oracle:rar5_read_overrun] A successful (non-error) read returning
        // more total bytes than the entry's declared size means the unpacker's
        // write/last_write pointers have outrun the declared file geometry --
        // the same offset/length inconsistency that lets the filter copy
        // read past the window buffer.
        if (size_is_set && declared >= 0 && total_delivered > declared) {
          fprintf(stderr,
                  "[oracle:rar5_read_overrun] delivered=%lld declared=%lld\n",
                  (long long)total_delivered, (long long)declared);
          std::abort();
        }
      }
    } else if (mode == 1) {
      // archive_read_data_block path: a different public entry into the same
      // region, exercising use_data / do_unpack with library-owned buffers.
      const void *block;
      size_t block_size;
      la_int64_t offset;
      int iters = 0;
      int r;
      while ((r = archive_read_data_block(a, &block, &block_size, &offset)) ==
             ARCHIVE_OK) {
        total_delivered += (int64_t)block_size;
        if (++iters > 100000)
          break;
        if (size_is_set && declared >= 0 && total_delivered > declared) {
          fprintf(stderr,
                  "[oracle:rar5_block_overrun] delivered=%lld declared=%lld\n",
                  (long long)total_delivered, (long long)declared);
          std::abort();
        }
      }
    } else {
      // Mix: read a little, then force a header advance so the remaining data
      // of this entry is skipped (anchors the original skip path too), then
      // continue. This varies the call order into process_base_block ->
      // rar5_read_data_skip.
      std::vector<uint8_t> buf(512, 0);
      ssize_t r = archive_read_data(a, buf.data(), buf.size());
      (void)r;
      // Next loop iteration's archive_read_next_header triggers the skip of
      // any unconsumed data via _archive_read_next_header2.
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the PoC's bytes-to-API mapping identical to the reference harness:
  // the whole (data, size) buffer is fed verbatim as the archive stream. We
  // only vary WHICH public consumption API we drive it through, so that the
  // stack reaching the rar5 filter region differs from the already-covered
  // skip path.
  //
  // Use one low-entropy selector byte (the last byte) to pick a mode without
  // disturbing the archive signature at the front, so the seed PoC still parses
  // as RAR5 in every mode.
  int mode = data[size - 1] % 3;

  run_once(data, size, mode);

  return 0;
}