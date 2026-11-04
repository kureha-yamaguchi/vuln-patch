#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Route-in: this harness opens a NEW route into the rar5 decode region by
// driving the parsed archive through archive_read_data_block() and
// rar5_read_data_skip() (via archive_read_data_skip), neither of which the
// reference generic loop drives the same way. We also register ONLY the rar5
// format reader (not format_all) to avoid double-registration misuse while
// still reaching process_block -> do_uncompress_block -> decode_number ->
// read_bits_16 for the H9 boundary over-read.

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
  if (size < 8)
    return 0;

  // Build a RAR5 container scaffold in-the-harness: the RAR5 signature must be
  // present for the format detector to select the rar5 reader. We splice the
  // fuzz bytes directly after the fixed signature so the fuzzer owns the block
  // headers, Huffman tables and the compressed bitstream that drive in_addr /
  // bit_addr to the cur_block_size-1 boundary inside do_uncompress_block.
  //
  // If the fuzzer's own input already carries the signature (the recorded PoC
  // begins with "Rar!\x1a\x07\x01\x00"), use it verbatim so the PoC maps 1:1
  // onto the API the same way the reference harness does.
  static const uint8_t kRar5Sig[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

  std::vector<uint8_t> input;
  if (size >= 8 && memcmp(data, kRar5Sig, 8) == 0) {
    // Anchor path: pass the PoC bytes through unchanged.
    input.assign(data, data + size);
  } else {
    // Explore path: prepend the fixed signature, let the fuzzer own the rest.
    input.reserve(size + 8);
    input.insert(input.end(), kRar5Sig, kRar5Sig + 8);
    input.insert(input.end(), data, data + size);
  }

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Register ONLY the rar5 reader — no format_all, avoiding the earlier
  // double-registration SEGV. No extra filters needed for a bare RAR5 stream.
  archive_read_support_format_rar5(a);

  Buffer buffer = {input.data(), input.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> scratch(getpagesize(), 0);

  struct archive_entry *entry;
  int header_count = 0;
  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    // NEW ROUTE: alternate between archive_read_data_block (the lower-level
    // entry point that walks straight into rar5_read_data -> uncompress_file
    // -> process_block -> do_uncompress_block) and archive_read_data_skip
    // (which flows through rar5_read_data_skip). Both drive the same decode
    // state into read_bits_16 at the block boundary, along a path the generic
    // reference loop does not take.
    if ((header_count & 1) == 0) {
      // Drive the decode region via archive_read_data_skip, which reaches
      // rar5_read_data_skip and still triggers block decompression bookkeeping.
      archive_read_data_skip(a);
    } else {
      // Drive the decode region via archive_read_data_block directly.
      const void *block;
      size_t block_size;
      int64_t offset;
      int dret;
      int iter = 0;
      while (iter++ < 4096) {
        dret = archive_read_data_block(a, &block, &block_size, &offset);
        if (dret == ARCHIVE_EOF || dret == ARCHIVE_FATAL)
          break;
        if (dret == ARCHIVE_RETRY)
          continue;
        if (block_size == 0)
          break;
      }
    }
  }

  archive_read_free(a);
  return 0;
}