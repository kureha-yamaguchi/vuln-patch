#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H4: read_bits_32 — large-distance match path.
//
// Route: drive archive_read_data over a RAR5 entry whose decode path produces
// a distance slot with dbits>4, so do_uncompress_block calls read_bits_32(rar,
// p, &add). read_bits_32 reads p[in_addr..in_addr+3] with no explicit upper
// bound; if the trimmed/merged block buffer leaves in_addr near its end, the
// 4-byte read runs past the allocation — the same root cause as read_bits_16's
// 3-byte over-read.
//
// This harness opens a NEW route among the accepted set: it uses
// archive_read_support_format_rar5() specifically (not format_all), it drives
// the read loop through archive_read_data_block() (the sparse/block accessor
// used by rar5_read_data's upper frame) in addition to a final archive_read_data
// call, and it re-anchors the RAR5 dialect by emitting the fixed RAR5 signature
// as a prefix so the fuzzer starts inside the right format even when its
// mutations damage the recorded PoC's leading bytes.
//
// The fuzz bytes own the compressed payload (block headers, Huffman tables,
// distance slots) so libFuzzer can steer dist_slot/2-1 > 4 and the block-size
// accounting freely; we do NOT clamp those controlling fields.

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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
static const uint8_t kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a 1-byte mode selector so later bytes map straight into the RAR5
  // container body; the fuzzer owns everything after it.
  if (size < 1)
    return 0;

  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // Build the input image in the harness. If the payload already carries the
  // RAR5 signature (the recorded PoC does), feed it verbatim so the seed is a
  // valid input for this harness. Otherwise, splice the fixed signature in
  // front so the fuzzer starts inside the RAR5 dialect and spends its budget
  // mutating the compressed block / distance-slot fields rather than
  // rediscovering the magic.
  std::vector<uint8_t> image;
  bool has_sig = payload_len >= sizeof(kRar5Sig) &&
                 memcmp(payload, kRar5Sig, sizeof(kRar5Sig)) == 0;

  if (has_sig) {
    image.assign(payload, payload + payload_len);
  } else {
    image.reserve(sizeof(kRar5Sig) + payload_len);
    image.insert(image.end(), kRar5Sig, kRar5Sig + sizeof(kRar5Sig));
    image.insert(image.end(), payload, payload + payload_len);
  }

  if (image.empty())
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // RAR5-specific route: only enable the rar5 reader (and common filters) so
  // the fuzzer's exploration stays concentrated on the touched region instead
  // of being diffused across every format.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {image.data(), image.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int hdr_ret;

  // Walk entries; the low bit of the mode selector decides whether we drive the
  // decompressor via archive_read_data_block() (the block accessor path, which
  // reaches rar5_read_data through archive_read_data_block/do_unpack) or via the
  // classic archive_read_data() copy loop. Both routes converge on
  // do_uncompress_block -> read_bits_32 for a dbits>4 distance slot; exercising
  // both gives the fuzzer two distinct entry orders into the same region.
  const bool use_block_api = (mode & 0x1) != 0;

  int entries_seen = 0;
  while (entries_seen < 8) {
    hdr_ret = archive_read_next_header(a, &entry);
    if (hdr_ret == ARCHIVE_EOF || hdr_ret == ARCHIVE_FATAL)
      break;
    if (hdr_ret == ARCHIVE_RETRY)
      continue;
    ++entries_seen;

    if (use_block_api) {
      // Drive decompression through archive_read_data_block — this pulls data
      // through the same uncompress_file/process_block/do_uncompress_block chain
      // but via the block virtual accessor, a call order no accepted harness
      // uses as its primary drive loop for the rar5-only format path.
      const void *blk = nullptr;
      size_t blk_sz = 0;
      la_int64_t blk_off = 0;
      int iter = 0;
      int r;
      while (iter < 4096 &&
             (r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
                 ARCHIVE_OK) {
        ++iter;
      }
      if (r == ARCHIVE_FATAL)
        break;
    } else {
      // Classic copy loop — reaches read_bits_32 through rar5_read_data's
      // use_data/do_unpack frames just like the reference harness, but confined
      // to the rar5 format.
      std::vector<uint8_t> out(4096, 0);
      la_ssize_t r;
      int iter = 0;
      while (iter < 4096 &&
             (r = archive_read_data(a, out.data(), out.size())) > 0) {
        ++iter;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}