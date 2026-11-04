#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// H6: parse_filter route.
//
// Root cause: read_bits_16 reads p[in_addr], p[in_addr+1], p[in_addr+2]
// with no explicit upper bound against cur_block_size. parse_filter() is a
// distinct caller of read_bits_16 (filter-type / filter-size decode path),
// reached from do_uncompress_block when the decoded literal is code 256. A
// crafted compressed block that emits a filter definition near the end of a
// short block drives read_bits_16 through parse_filter's cursor, where the
// loop-body guard in do_uncompress_block does not protect the over-read.
//
// Route: we build a RAR5 container in the harness (fixed magic + signature)
// and splice the fuzzer-owned bytes into the compressed body so mutations
// land in the block header / Huffman table / filter-definition bits. We then
// drive the data path through archive_read_next_header + archive_read_data,
// which reaches parse_filter -> read_bits_16 for filter-bearing blocks.
//
// We register ONLY the rar5 format (not format_all) to avoid the unrelated
// duplicate-registration / rar5_cleanup SEGV. We do not enable any filters.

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
  // RAR5 signature is 8 bytes: "Rar!\x1a\x07\x01\x00".
  // The recorded PoC already begins with exactly this signature, so when the
  // fuzzer feeds the seed we want to pass it through essentially verbatim.
  static const uint8_t rar5_sig[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

  // Build the container. If the input already carries the RAR5 signature
  // (the PoC and its mutations do), use it as-is so the anchor seed reaches
  // the exact parsed state it was shaped for. Otherwise, prepend a valid
  // signature so the fuzzer starts "inside" the RAR5 dialect and its bytes
  // flow into the block header / table / filter fields.
  std::vector<uint8_t> container;
  bool has_sig = (size >= 8) && (memcmp(data, rar5_sig, 8) == 0);

  if (has_sig) {
    container.assign(data, data + size);
  } else {
    container.reserve(8 + size);
    container.insert(container.end(), rar5_sig, rar5_sig + 8);
    // Splice the entire fuzz payload after the signature: these bytes become
    // the base-block headers, compressed block header, Huffman tables and
    // filter-definition bits that parse_filter / read_bits_16 consume.
    container.insert(container.end(), data, data + size);
  }

  if (container.empty())
    return 0;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Register ONLY rar5. Do NOT call archive_read_support_format_all and do
  // NOT enable filters: that duplicate-registration path triggers an
  // unrelated get_context-on-NULL SEGV in rar5_cleanup, which is not the
  // over-read root cause this set targets.
  if (archive_read_support_format_rar5(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);

  struct archive_entry *entry = nullptr;
  int hdr_iters = 0;
  while (hdr_iters++ < 8) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Drive the decompression path for this entry. This is the anchored
    // call chain: archive_read_data -> rar5_read_data -> do_unpack ->
    // uncompress_file -> do_uncompress_file -> process_block ->
    // do_uncompress_block -> parse_filter -> read_bits_16.
    la_ssize_t r;
    int data_iters = 0;
    while (data_iters++ < 4096) {
      r = archive_read_data(a, data_buffer.data(), data_buffer.size());
      if (r <= 0)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}