#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

// In-memory reader feeding the whole buffer at once (same bytes->API mapping
// as the reference harness: no length prefix, no re-encoding).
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

// RAR5 signature: "Rar!\x1a\x07\x01\x00"
const uint8_t kRar5Magic[8] = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Build the variant container: force the RAR5 dialect by emitting the fixed
  // signature, then splice the fuzzer-owned bytes behind it so the mutator
  // starts inside the RAR5 parser (block headers, Huffman tables, and the
  // filter-definition bit stream that reaches parse_filter_data).
  //
  // We carve a single control byte so the fuzzer can bias how much of its
  // payload lands after the magic (this only affects the in-memory layout,
  // the controlling block_size / table / filter fields remain fully mutable).
  if (size < 1)
    return 0;

  uint8_t ctrl = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  // Optionally drop a few leading payload bytes so the fuzzer can slide the
  // block/table/filter structure relative to the signature. Keep it bounded.
  size_t skip = (size_t)(ctrl % 8);
  if (skip > payload_len)
    skip = payload_len;
  payload += skip;
  payload_len -= skip;

  std::vector<uint8_t> input;
  input.reserve(sizeof(kRar5Magic) + payload_len);

  // If the payload already begins with the RAR5 magic (e.g. the recorded PoC
  // is fed through the +1 control byte), don't double-prefix it: just use the
  // payload verbatim so the anchored seed stays byte-exact.
  bool payload_has_magic =
      payload_len >= sizeof(kRar5Magic) &&
      memcmp(payload, kRar5Magic, sizeof(kRar5Magic)) == 0;

  if (!payload_has_magic)
    input.insert(input.end(), kRar5Magic, kRar5Magic + sizeof(kRar5Magic));
  input.insert(input.end(), payload, payload + payload_len);

  if (input.empty())
    return 0;

  // ---- Route A: drain via archive_read_data_block (the public entry that
  //      archive_read_data uses internally, but which no accepted harness
  //      calls directly). This drives rar5_read_data -> do_unpack ->
  //      uncompress_file -> ... -> do_uncompress_block, and when the Huffman
  //      decode yields command code 256 it enters parse_filter ->
  //      parse_filter_data -> read_bits_16 on the (possibly short) block
  //      buffer. ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {input.data(), input.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        int hdr_count = 0;
        while (hdr_count < 8) {
          int ret = archive_read_next_header(a, &entry);
          if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
            break;
          if (ret == ARCHIVE_RETRY)
            continue;
          hdr_count++;

          // Pull decompressed data block-by-block through the sibling public
          // API. This forces repeated process_block / do_uncompress_block
          // iterations, giving the filter-definition path many chances to run
          // the bit cursor off the end of a crafted short block.
          const void *blk;
          size_t blk_size;
          la_int64_t blk_off;
          int blocks = 0;
          while (blocks < 4096) {
            int r = archive_read_data_block(a, &blk, &blk_size, &blk_off);
            if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL || r == ARCHIVE_WARN)
              break;
            if (r != ARCHIVE_OK && r != ARCHIVE_RETRY)
              break;
            blocks++;
          }
        }
      }
      archive_read_free(a);
    }
  }

  // ---- Route B: same bytes, but reach the decoder through the skip path.
  //      rar5_read_data_skip -> rar5_read_data (skip_mode) -> do_unpack ->
  //      uncompress_file, which still parses blocks/tables and can walk into
  //      parse_filter_data. This is a distinct entry ordering into the touched
  //      region (archive_read_data_skip is a public API no accepted harness
  //      drives into RAR5 decode). ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {input.data(), input.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        int hdr_count = 0;
        while (hdr_count < 8) {
          int ret = archive_read_next_header(a, &entry);
          if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
            break;
          if (ret == ARCHIVE_RETRY)
            continue;
          hdr_count++;

          // Skipping an entry drives the RAR5 unpacker in skip_mode, exercising
          // the same block/filter parsing route via a different call order.
          int r = archive_read_data_skip(a);
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}