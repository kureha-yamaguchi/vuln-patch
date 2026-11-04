#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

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
  if (size < 1)
    return 0;

  // Carve a single control byte to pick how we drive the parsed state,
  // then hand the REMAINING bytes to the API exactly like the reference
  // harness (no re-encoding, no length prefix). The recorded PoC remains a
  // valid seed because mutators can zero the control byte, leaving the
  // original byte stream intact as the archive body.
  const uint8_t mode = data[0];
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {body, body_len};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 4096)
      break;

    // NEW ROUTE: drive the uncompression/CRC region through the sparse
    // block interface (archive_read_data_block -> rar5_read_data ->
    // do_unpack -> uncompress_file -> do_uncompress_file -> push_window_data
    // -> push_data -> push_data_ready -> update_crc -> crc32), which the
    // accepted POSIX-read harness never exercises. We also interleave
    // skip, which flips rar->skip_mode and forces the solid-stream
    // side-effect path through push_data_ready / run_filter.
    const int selector = mode & 0x03;

    if (selector == 0) {
      // Pure block-read loop: the direct new entry path into the region.
      for (int iter = 0; iter < 100000; ++iter) {
        const void *block = nullptr;
        size_t block_size = 0;
        int64_t offset = 0;
        int r = archive_read_data_block(a, &block, &block_size, &offset);
        if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
          break;
        if (r < ARCHIVE_WARN)
          break;

        // Oracle: any correct implementation that hands us a non-empty
        // block must give us a non-NULL buffer. The known root cause is a
        // bogus (buf,size) pair computed from window offsets feeding
        // update_crc/crc32; the same invalid pairing would surface here as
        // size>0 with a NULL buffer, a non-crashing symptom a fix might
        // leave behind.
        if (block_size > 0 && block == nullptr) {
          fprintf(stderr,
                  "[oracle:rar5_block_null] non-empty block with NULL buffer "
                  "(size=%zu offset=%lld)\n",
                  block_size, (long long)offset);
          std::abort();
        }
        // Offsets must be non-negative for a well-formed output stream.
        if (offset < 0) {
          fprintf(stderr,
                  "[oracle:rar5_block_neg_offset] negative block offset "
                  "(size=%zu offset=%lld)\n",
                  block_size, (long long)offset);
          std::abort();
        }
      }
    } else if (selector == 1) {
      // Skip-then-block: force rar5_read_data_skip (sets skip_mode, drives
      // do_unpack with discarded output) and then read, mixing the
      // skip/non-skip branches of push_data_ready across the same stream.
      archive_read_data_skip(a);
      for (int iter = 0; iter < 100000; ++iter) {
        const void *block = nullptr;
        size_t block_size = 0;
        int64_t offset = 0;
        int r = archive_read_data_block(a, &block, &block_size, &offset);
        if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
          break;
        if (r < ARCHIVE_WARN)
          break;
        if (block_size > 0 && block == nullptr) {
          fprintf(stderr,
                  "[oracle:rar5_block_null] non-empty block with NULL buffer "
                  "after skip (size=%zu offset=%lld)\n",
                  block_size, (long long)offset);
          std::abort();
        }
      }
    } else if (selector == 2) {
      // Block-then-skip interleave: pull a few blocks, then skip the rest.
      // This exercises use_data draining already-ready data_ready entries
      // before skip_mode re-enters do_unpack.
      for (int iter = 0; iter < 64; ++iter) {
        const void *block = nullptr;
        size_t block_size = 0;
        int64_t offset = 0;
        int r = archive_read_data_block(a, &block, &block_size, &offset);
        if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
          break;
        if (r < ARCHIVE_WARN)
          break;
        if (block_size > 0 && block == nullptr) {
          fprintf(stderr,
                  "[oracle:rar5_block_null] non-empty block with NULL buffer "
                  "(interleave, size=%zu)\n",
                  block_size);
          std::abort();
        }
      }
      archive_read_data_skip(a);
    } else {
      // Anchor-like path but through a fixed-size POSIX read that keeps the
      // same bytes-to-API mapping as the reference harness, ensuring the
      // recorded PoC still drives archive_read_data -> rar5_read_data ->
      // uncompress_file -> ... -> crc32 when the control byte selects it.
      uint8_t sink[4096];
      la_ssize_t r;
      long guard = 0;
      while ((r = archive_read_data(a, sink, sizeof(sink))) > 0) {
        if (++guard > 100000)
          break;
      }
      // r <= 0 here: EOF, WARN, RETRY or FATAL; loop ends.
    }
  }

  archive_read_free(a);
  return 0;
}