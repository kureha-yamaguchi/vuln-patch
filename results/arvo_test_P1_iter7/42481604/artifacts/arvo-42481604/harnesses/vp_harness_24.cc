#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H2: read_consume_bits (match-copy distance-extra-bits decode path).
//
// Route into the region: build a RAR5 container header in the harness so the
// library immediately selects the rar5 reader, splice the fuzzer-owned bytes
// into the compressed-block payload area, then drive the parsed entry through
// archive_read_data_block() (a public entry point NOT used by the reference
// harness, which uses archive_read_data()). Both ultimately reach
// rar5_read_data -> ... -> do_uncompress_block, but the data_block route gives
// the fuzzer a distinct entry path into the touched code, and the spliced
// block payload lets mutation drive the bit cursor past the end of the block
// buffer inside read_consume_bits/read_bits_16.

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

// The RAR5 signature. The library recognises this and selects the rar5 reader.
const uint8_t kRar5Magic[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00  // "Rar!\x1a\x07\x01\x00"
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need some raw bytes to splice into the block payload.
  if (size < 16)
    return 0;

  // Carve a couple of controlling knobs from the first bytes so the fuzzer can
  // steer block-size / header shaping without clobbering the whole payload.
  // We do NOT clamp these to "safe" values: that is the whole point.
  const uint8_t knob0 = data[0];
  const uint8_t knob1 = data[1];

  // Build a container that starts with a valid RAR5 magic, followed by the
  // fuzzer's own bytes which form the (mutated) base blocks / compressed block
  // headers / Huffman table bytes / block payload. The seeded PoC already
  // carries a complete valid-enough RAR5 stream after its magic, so we keep the
  // "magic then fuzz-bytes" mapping identical to the PoC's layout: the PoC's
  // first 8 bytes ARE this magic, so when the seed is fed in we end up with the
  // magic twice only if we blindly prepend. To preserve the PoC byte-to-API
  // mapping exactly, detect an already-present magic and pass the bytes through
  // unchanged; otherwise synthesise the magic in front.
  std::vector<uint8_t> container;
  bool has_magic = (size >= sizeof(kRar5Magic)) &&
                   (memcmp(data, kRar5Magic, sizeof(kRar5Magic)) == 0);

  if (has_magic) {
    // Pass the fuzz bytes through verbatim: this keeps the recorded PoC a valid
    // seed (same bytes-to-API mapping as the reference harness).
    container.assign(data, data + size);
  } else {
    // Start inside the rar5 dialect: emit the fixed magic, then splice the
    // fuzzer bytes as the remainder of the stream. The two knobs nudge the
    // first payload byte that often lands in a block-size / flags field.
    container.reserve(sizeof(kRar5Magic) + size);
    container.insert(container.end(), kRar5Magic,
                     kRar5Magic + sizeof(kRar5Magic));
    container.insert(container.end(), data, data + size);
    // Perturb two spliced bytes so mutation of the payload region is coupled to
    // the leading knobs (helps drive cur_block_size vs bit cursor near EOB).
    if (container.size() > sizeof(kRar5Magic) + 0)
      container[sizeof(kRar5Magic) + 0] ^= knob0;
    if (container.size() > sizeof(kRar5Magic) + 1)
      container[sizeof(kRar5Magic) + 1] ^= knob1;
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  // Enable only the rar5 reader explicitly as well as the generic set, so we
  // are firmly in the touched format regardless of auto-detection order.
  archive_read_support_format_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int hdr_count = 0;
  while (hdr_count < 8) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    ++hdr_count;

    // NEW ROUTE: drive the decompressor through archive_read_data_block()
    // rather than archive_read_data(). This reaches rar5_read_data ->
    // do_unpack -> uncompress_file -> ... -> do_uncompress_block, where the
    // match-copy path calls read_consume_bits (H2) near end of block.
    const void *block = nullptr;
    size_t block_size = 0;
    la_int64_t offset = 0;
    int guard = 0;
    while (guard++ < 4096) {
      int r = archive_read_data_block(a, &block, &block_size, &offset);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (block_size == 0 && r != ARCHIVE_OK)
        break;
      // Keep pulling blocks; the decode work happens inside the library.
      if (r != ARCHIVE_OK)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}