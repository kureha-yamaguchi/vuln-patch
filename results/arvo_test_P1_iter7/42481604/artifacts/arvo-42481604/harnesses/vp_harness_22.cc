#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

// Reader callback matching the reference harness's byte-to-API mapping:
// the whole (buf,len) is handed to libarchive as a single block.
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
  // The recorded PoC begins with the RAR5 signature "Rar!\x1a\x07\x01\x00".
  // The reference harness feeds (data,size) verbatim; we keep that mapping so
  // the seed PoC still drives the exact same parse. We additionally steer the
  // route: instead of only archive_read_data(), we also exercise the sibling
  // data-consumption entry point archive_read_data_skip() (-> rar5_read_data_skip
  // -> rar5_read_data -> do_unpack -> uncompress_file -> ... -> process_block
  // -> parse_tables -> read_bits_16) so the decoder's bit reader is reached
  // through the table-present loading path as well as the normal data path.
  //
  // We decode which exploration mode to use from the LAST byte, so the leading
  // bytes (the signature and header region that the PoC owns) are left fully
  // intact for libFuzzer's mutations of the PoC to vary.
  if (size < 8)
    return 0;

  // Require the RAR5 signature up front so we spend our time inside the RAR5
  // decompressor region rather than other formats' header parsers (which is
  // where the unrelated __archive_errx exit lives). This keeps the PoC valid
  // (it starts with exactly this signature) while constraining mutations away
  // from the unrelated crash path and toward the bit-reader region.
  static const uint8_t kRar5Sig[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};
  if (memcmp(data, kRar5Sig, sizeof(kRar5Sig)) != 0)
    return 0;

  // Mode selection does not consume a prefix; take it from the tail so the
  // front of the buffer (what the PoC shaped) reaches the API unchanged.
  const uint8_t mode = data[size - 1] & 0x03;

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Register only the RAR5 format so we stay inside the target region and do
  // not wander into unrelated format header handlers. Filters stay broad.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);
  struct archive_entry *entry = nullptr;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // Drive the decompressor through a chosen data-consumption path. All of
    // these funnel into rar5_read_data -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> process_block, which (for a table-present block)
    // calls parse_tables -> read_bits_16 before do_uncompress_block runs.
    switch (mode) {
      case 0: {
        // Normal full read: anchor path, keeps the PoC's own crash reachable.
        la_ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return 0;
        }
        break;
      }
      case 1: {
        // Sibling entry point: skip consumes the entry's data through
        // rar5_read_data_skip -> rar5_read_data, reaching the same bit reader
        // via a call path no accepted harness drives to completion here.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return 0;
        }
        break;
      }
      case 2: {
        // Block-level read entry point (archive_read_data_block ->
        // rar5_read_data) interleaved with the entry iteration; another route
        // into do_unpack / uncompress_file.
        const void *b = nullptr;
        size_t blen = 0;
        la_int64_t off = 0;
        int r;
        while ((r = archive_read_data_block(a, &b, &blen, &off)) == ARCHIVE_OK)
          ;
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return 0;
        }
        break;
      }
      default: {
        // Mixed order: a short block read first, then a skip. This drives
        // process_block once (loading tables / partial decode) and then forces
        // the remaining data through the skip path, re-entering the bit reader
        // with a partially advanced bit cursor (in_addr/bit_addr already moved),
        // which is exactly the state the root-cause assumption cares about.
        const void *b = nullptr;
        size_t blen = 0;
        la_int64_t off = 0;
        int r = archive_read_data_block(a, &b, &blen, &off);
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return 0;
        }
        r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL) {
          archive_read_free(a);
          return 0;
        }
        break;
      }
    }
  }

  archive_read_free(a);
  return 0;
}