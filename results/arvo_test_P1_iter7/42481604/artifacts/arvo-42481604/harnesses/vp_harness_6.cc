#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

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

// The RAR5 signature. Keeping this fixed lets the fuzzer start "inside"
// the rar5 dialect so its mutations shape block headers / Huffman tables /
// filter-definition bits rather than re-discovering the container magic.
const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00
};

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a little payload beyond the signature to form a block.
  if (size < 16)
    return 0;

  // Build the container in-harness: fixed RAR5 signature followed by the
  // fuzzer-owned bytes. Those bytes become the base-block headers, the
  // compressed block header (block_size field), Huffman tables, and the
  // literal/filter-definition bit stream that drives
  //   do_uncompress_block -> (literal code 256) -> parse_filter ->
  //   parse_filter_data -> read_bits_16
  // We do NOT clamp block_size or filter fields: the whole range is left
  // to the fuzzer so a short/truncated block drives the unguarded 3-byte
  // read_bits_16 over-read in the filter-definition path.
  std::vector<uint8_t> input;
  input.reserve(sizeof(kRar5Sig) + size);
  input.insert(input.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));

  // Skip the first 8 fuzz bytes if they happen to reproduce the signature,
  // otherwise splice the fuzz payload directly after our fixed signature.
  size_t off = 0;
  if (size >= sizeof(kRar5Sig) &&
      memcmp(data, kRar5Sig, sizeof(kRar5Sig)) == 0) {
    off = sizeof(kRar5Sig);
  }
  input.insert(input.end(), data + off, data + size);

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Register ONLY the rar5 format and no decompression filters. This keeps
  // execution inside the rar5 bit-reader / decompression / filter-definition
  // region and steers away from the unrelated __archive_errx exit() path in
  // other formats' UTF-8 pathname handling.
  archive_read_support_format_rar5(a);

  Buffer buffer = {input.data(), input.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Drive at most a couple of entries; the interesting work is the data
  // decompression of the first file entry.
  for (int entries = 0; entries < 4; ++entries) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    if (ret == ARCHIVE_WARN) {
      // keep going; a warning on the header still lets us try the data path
    }

    // NEW ROUTE: instead of the reference harness's archive_read_data()
    // into a fixed-size buffer, use archive_read_data_block(), which enters
    // archive_read_data_block -> rar5_read_data -> do_unpack ->
    // uncompress_file -> do_uncompress_file -> process_block ->
    // do_uncompress_block. When a decoded literal == 256, that goes through
    // parse_filter -> parse_filter_data -> read_bits_16 (H5), a caller of
    // the faulting bit-reader that the loop-body guard does not protect.
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t offset = 0;

    for (int iters = 0; iters < 4096; ++iters) {
      int r = archive_read_data_block(a, &block, &block_size, &offset);
      if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL || r == ARCHIVE_WARN)
        break;
      if (r == ARCHIVE_RETRY)
        continue;
      if (block_size == 0)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}