#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3 route: decode_code_length length-code decode path.
//
// This harness drives the RAR5 decompressor from the public API, but it
// diverges from the reference target in two important ways:
//
//   (1) It uses the seekable/block reader path: instead of returning the
//       whole buffer in one shot, the reader callback hands the library the
//       input in SMALL fragments.  That changes how read_ahead / merge_block
//       assemble the compressed block buffer (short reads force the library
//       to copy / re-stage block bytes), exercising a different staging path
//       into do_uncompress_block -> decode_code_length -> read_bits_16 than
//       the single-shot reader used by the accepted harnesses.
//
//   (2) It calls archive_read_data_block() (not plain archive_read_data())
//       as the primary data-pulling entry point for the entry, and also
//       exercises archive_read_data_skip() to drive rar5_read_data_skip().
//       Neither of those drive the decode loop with this fragmented reader
//       in the accepted set.
//
// The fuzzer owns the compressed bit bytes; the Huffman table contents and
// block_size field it mutates decide what num value decode_number produces,
// and whether num >= 262 steers do_uncompress_block into decode_code_length,
// which reads extra length bits off a short block buffer -- the H3 sibling.

namespace {

struct FragBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t frag;  // fragment size for each reader_callback call
};

ssize_t frag_reader_callback(struct archive *a, void *client_data,
                             const void **block) {
  (void)a;
  FragBuffer *fb = reinterpret_cast<FragBuffer *>(client_data);
  if (fb->pos >= fb->len) {
    *block = fb->buf;
    return 0;
  }
  size_t remaining = fb->len - fb->pos;
  size_t take = fb->frag;
  if (take == 0) take = 1;
  if (take > remaining) take = remaining;
  *block = fb->buf + fb->pos;
  fb->pos += take;
  return (ssize_t)take;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a small control header from the front of the fuzz input; the
  // remainder is the archive bytes handed to libarchive verbatim (same
  // bytes-to-API mapping as the reference harness, so the recorded PoC is a
  // valid seed -- we just read it in fragments and pull via the block API).
  if (size < 2)
    return 0;

  // Fragment size is fuzzer-controlled: small fragments stress the
  // read_ahead / merge_block staging that sizes the block buffer that
  // read_bits_16 over-reads. Give libFuzzer the whole range.
  uint8_t frag_ctrl = data[0];
  uint8_t mode_ctrl = data[1];

  const uint8_t *arc = data + 2;
  size_t arc_len = size - 2;
  if (arc_len == 0)
    return 0;

  // Map the control byte to a fragment size. Cover the full span from 1 byte
  // (maximally fragmented, forces lots of re-staging) up to the whole buffer.
  size_t frag;
  {
    // Spread values across a useful range of small chunk sizes.
    static const size_t kSizes[] = {1, 2, 3, 4, 5, 6, 7, 8,
                                    11, 13, 16, 24, 32, 64, 128, 0 /*whole*/};
    frag = kSizes[frag_ctrl & 0x0f];
    if (frag == 0)
      frag = arc_len;
  }

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  FragBuffer fb = {arc, arc_len, 0, frag};

  if (archive_read_open(a, &fb, nullptr, frag_reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> scratch(4096, 0);

  struct archive_entry *entry;
  int header_count = 0;
  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    // Choose, per fuzzer control, how we pull the entry's data. Both routes
    // flow into rar5_read_data -> uncompress_file -> ... -> do_uncompress_block
    // -> decode_code_length -> read_bits_16, but via distinct public entry
    // points and consume accounting.
    if (mode_ctrl & 0x01) {
      // Block-oriented pull: archive_read_data_block drives
      // archive_read_data_block -> rar5_read_data directly, with the library
      // owning the returned buffer (we must NOT free it).
      const void *block;
      size_t block_size;
      la_int64_t block_offset;
      int iters = 0;
      int r;
      while ((r = archive_read_data_block(a, &block, &block_size,
                                          &block_offset)) == ARCHIVE_OK) {
        if (++iters > 4096)
          break;
        if (block_size == 0)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else if (mode_ctrl & 0x02) {
      // Skip path: drives rar5_read_data_skip -> rar5_read_data.
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Buffered pull via archive_read_data (anchor route, but through the
      // fragmented reader so the block staging differs from the reference).
      la_ssize_t r;
      int iters = 0;
      while ((r = archive_read_data(a, scratch.data(), scratch.size())) > 0) {
        if (++iters > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}