#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Sibling-bug harness for the RAR5 e8e9/circular_memcpy heap-buffer-overflow.
//
// Root cause (from crash report): run_e8e9_filter() / circular_memcpy() trust
// filter descriptor fields (flt->block_start, flt->block_length) and the
// cstate window geometry (window_buf, window_mask, solid_offset) to be mutually
// consistent. A crafted RAR5 stream installs a filter whose
//   solid_offset + block_start + block_length
// walks past the allocated window_buf, so circular_memcpy() reads OOB while
// filling filtered_buf. The reference harness drives read_next_header +
// read_data generically; that path triggered the original PoC through
// rar5_read_data_skip() when a *following* base block skips unprocessed data of
// a solid archive.
//
// To find SIBLINGS we drive the same parsed state through *different* API call
// orders and the sibling entry paths into the filter machinery:
//   - archive_read_data (streams through do_unpack -> uncompress_file ...)
//   - archive_read_data_block (another virtual entry into read_data)
//   - archive_read_data_skip explicitly (the frame #7 in the report)
//   - interleaving header reads and data reads so solid-archive state is
//     carried forward differently than the reference harness does.
//
// Anchor: the (data,size) bytes are fed to archive_read_open via a reader
// callback exactly as the reference harness does, so the recorded PoC remains a
// valid seed.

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

// Drive one fully-configured archive through a chosen read strategy.
void run_strategy(const uint8_t *data, size_t size, int mode) {
  struct archive *a = archive_read_new();
  if (!a)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;  // avoid pathological loops

    switch (mode & 3) {
      case 0: {
        // Classic: drain with archive_read_data (reference-ish).
        ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 1: {
        // Explicitly skip every entry's data. This drives
        // rar5_read_data_skip() directly (the frame #7 path in the report)
        // for *every* header, exercising the solid-archive extract-and-dispose
        // branch under a different call order than draining+implicit-skip.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 2: {
        // Use the block API (archive_read_data_block -> read_data), a sibling
        // virtual entry point into the same uncompress/apply_filters machinery.
        const void *blk;
        size_t blen;
        la_int64_t boff;
        int r;
        int guard = 0;
        while ((r = archive_read_data_block(a, &blk, &blen, &boff)) ==
               ARCHIVE_OK) {
          if (++guard > 100000)
            break;
        }
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 3: {
        // Mixed: read a little, then skip the rest. This leaves partial
        // bytes_remaining state that the next header's process_base_block()
        // must clean up via rar5_read_data_skip() — exactly the frame chain
        // in the crash report, but reached with nonzero prior consumption.
        ssize_t r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size() / 2 + 1);
        if (r == ARCHIVE_FATAL)
          goto done;
        int rs = archive_read_data_skip(a);
        if (rs == ARCHIVE_FATAL)
          goto done;
        break;
      }
    }
  }

done:
  archive_read_free(a);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Use the first byte only to pick an exploration strategy; the WHOLE input
  // (including byte 0) is still handed to the archive reader unchanged, so the
  // recorded PoC maps straight through for every strategy.
  int mode = data[0];

  // Anchor strategy 0 always runs on the raw input so the seed PoC's original
  // path is preserved regardless of the selector byte.
  run_strategy(data, size, 0);

  // Then explore a different call order driven by the mutated input.
  if ((mode & 3) != 0)
    run_strategy(data, size, mode);

  return 0;
}