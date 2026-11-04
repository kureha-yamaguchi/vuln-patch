#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// In-memory reader, same bytes->API mapping as the reference harness.
namespace {
struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the RAR5 signature region to have any chance of reaching
  // the rar5 compressed-block decoder (process_block / do_uncompress_block).
  if (size < 8)
    return 0;

  // RAR5 signature: "Rar!\x1a\x07\x01\x00"
  static const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a,
                                      0x07, 0x01, 0x00};

  // Build the container IN the harness: force the fixed RAR5 signature so the
  // library takes the rar5 branch and the fuzzer starts "inside the dialect",
  // then splice the fuzz bytes (block headers, block_size field, Huffman table
  // bytes, compressed block body) right after the signature. This lets the
  // fuzzer mutate the block_size field / block bytes freely (the controlling
  // fields for H8: cur_block_size derived from block_size, and the compressed
  // block body length), driving process_block's read_ahead(4+cur_block_size)
  // against a block whose decode consumes cur_block_size+2 bytes.
  std::vector<uint8_t> container;
  container.reserve(size + 8);
  container.insert(container.end(), kRar5Sig, kRar5Sig + 8);
  // Everything after the signature in the fuzz input becomes the body.
  // Skip the first 8 bytes of fuzz input (the fuzzer tends to keep the PoC's
  // own signature there; we drop it and use our own fixed signature) so the
  // carved-in fields line up with the real post-signature RAR5 structures.
  container.insert(container.end(), data + 8, data + size);

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to RAR5 only. This keeps us inside the region of interest and
  // avoids wandering into unrelated format parsers; it does not weaken the
  // ability to reach the compressed-block bit reader.
  archive_read_support_format_rar5(a);
  // No filter/compression front-end needed for a raw rar5 stream, but enable
  // all filters to stay faithful to how the recorded PoC was consumed.
  archive_read_support_filter_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Walk headers. We cap iterations to keep per-input work bounded and fast.
  int header_count = 0;
  while (header_count++ < 8) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // NEW ROUTE: alternate between archive_read_data_block and
    // archive_read_data_skip. The skip path routes through
    // rar5_read_data_skip -> rar5_read_data -> do_unpack -> uncompress_file
    // -> do_uncompress_file -> process_block -> do_uncompress_block ->
    // decode_number -> read_bits_16, i.e. it drives the SAME single-file
    // block decoder (H8: process_block's cur_block_size bound) through an
    // entry path that the accepted harness set does not exercise.
    //
    // We decide per-entry (deriving the choice from the carved body) which
    // route to take, so the fuzzer can explore both the read-data and
    // read-skip entries into process_block.
    uint8_t route_sel = 0;
    if (container.size() > 8)
      route_sel = container[8];

    if (route_sel & 0x01) {
      // Skip route: drives the decompressor via rar5_read_data_skip.
      // Bounded number of skips so a short block that advances in_addr near
      // the end of cur_block_size still re-enters do_uncompress_block and
      // hits read_bits_16 at the unguarded boundary.
      int skips = 0;
      while (skips++ < 64) {
        int sret = archive_read_data_skip(a);
        if (sret == ARCHIVE_EOF || sret == ARCHIVE_FATAL ||
            sret == ARCHIVE_WARN)
          break;
        if (sret == ARCHIVE_RETRY)
          continue;
        // ARCHIVE_OK: for a single file this consumes the whole entry; move on.
        break;
      }
    } else {
      // Data-block route: pull decompressed blocks directly. This drives
      // process_block repeatedly; a crafted/short block_size leaves <3
      // trailing bytes so read_bits_16's p[in_addr+1]/p[in_addr+2] over-read
      // the read_ahead(4+cur_block_size) buffer.
      const void *block = nullptr;
      size_t blen = 0;
      int64_t boff = 0;
      int reads = 0;
      while (reads++ < 256) {
        int dret = archive_read_data_block(a, &block, &blen, &boff);
        if (dret == ARCHIVE_EOF || dret == ARCHIVE_FATAL)
          break;
        if (dret == ARCHIVE_RETRY)
          continue;
        if (dret != ARCHIVE_OK)
          break;
        if (blen == 0)
          continue;
      }
    }
  }

  archive_read_free(a);
  return 0;
}