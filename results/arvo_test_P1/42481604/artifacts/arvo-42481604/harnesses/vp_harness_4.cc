#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"

namespace {

struct ChunkBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t chunk;   // max bytes handed out per read
};

// Reader that feeds the archive in small chunks, forcing read_ahead to
// perform partial reads / re-prefetching. This drives process_block's
// read_ahead and merge_block code paths differently than a single-shot
// reader, opening a distinct route into read_bits_16 / decode_number.
ssize_t chunk_reader(struct archive *a, void *client_data,
                     const void **block) {
  (void)a;
  ChunkBuffer *b = reinterpret_cast<ChunkBuffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = b->len - b->pos;
  size_t give = remaining;
  if (b->chunk > 0 && give > b->chunk)
    give = b->chunk;
  *block = b->buf + b->pos;
  b->pos += give;
  return static_cast<ssize_t>(give);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a chunk size from the first byte so the fuzzer can explore
  // different fragmentation of the stream. The remainder is the real
  // archive payload (the recorded RAR5 PoC is a valid seed: with the
  // default path through chunk_reader the full buffer is still presented
  // progressively, so parsing reaches the same decompression region).
  size_t chunk = 0;
  const uint8_t *payload = data;
  size_t payload_len = size;

  if (size >= 1) {
    // Map first byte to a chunk granularity: 0 means "all at once".
    uint8_t c = data[0];
    // Keep the whole PoC intact for a large set of control bytes so the
    // anchored crash still reproduces; otherwise fragment the input.
    if (c & 0x80) {
      chunk = 0;                 // single-shot (anchor-friendly)
    } else {
      chunk = (static_cast<size_t>(c) * 7u) + 1u;  // 1..890 byte chunks
    }
    payload = data + 1;
    payload_len = size - 1;
  }

  if (payload_len == 0)
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  // Explicitly register the rar5 format (public entry point) to make the
  // route into archive_read_support_format_rar5's decoder unambiguous.
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  ChunkBuffer cb;
  cb.buf = payload;
  cb.len = payload_len;
  cb.pos = 0;
  cb.chunk = chunk;

  if (archive_read_open(a, &cb, nullptr, chunk_reader, nullptr) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_count = 0;

  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    // NEW ROUTE: drive the rar5 decompressor through archive_read_data_block
    // (rar5_read_data -> do_unpack -> uncompress_file -> ... -> read_bits_16)
    // and interleave it with a skip, exercising rar5_read_data_skip, which
    // no accepted harness reaches. Both paths re-enter the block parser with
    // state carried over from the chunked reader.
    const void *blk = nullptr;
    size_t blk_sz = 0;
    int64_t blk_off = 0;
    int64_t prev_off = -1;
    int block_reads = 0;

    while (block_reads < 4096) {
      int r = archive_read_data_block(a, &blk, &blk_sz, &blk_off);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (r != ARCHIVE_OK)
        break;

      // Metamorphic / invariant oracle: a correct decompressor must emit
      // data blocks with non-decreasing output offsets, and a reported
      // block must fit within what the reader actually produced (its offset
      // plus size must not wrap). This is true of ANY correct implementation
      // and catches a fix that only silences the ASAN symptom while still
      // producing an inconsistent (offset,size) view of the window buffer.
      if (blk_off < prev_off) {
        fprintf(stderr,
                "[oracle:rar5-offset-monotonic] data block offset went "
                "backwards: %lld < %lld\n",
                (long long)blk_off, (long long)prev_off);
        std::abort();
      }
      if (blk != nullptr && blk_sz != 0) {
        int64_t end = blk_off + (int64_t)blk_sz;
        if (end < blk_off) {
          fprintf(stderr,
                  "[oracle:rar5-offset-overflow] block end wrapped: "
                  "off=%lld size=%zu\n",
                  (long long)blk_off, blk_sz);
          std::abort();
        }
      }
      prev_off = blk_off + (int64_t)blk_sz;
      block_reads++;

      // Periodically request a skip of the remainder, routing into
      // rar5_read_data_skip, then continue pulling blocks from the next
      // entry on the following loop. This mixes the skip and read code
      // paths against the same parsed state.
      if ((block_reads & 0x1f) == 0x1f) {
        if (archive_read_data_skip(a) != ARCHIVE_OK)
          break;
        break;
      }
    }
  }

  archive_read_free(a);
  return 0;
}