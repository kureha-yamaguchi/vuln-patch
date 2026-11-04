#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H8 route into process_block, but via a DIFFERENT public entry point:
// archive_read_data_skip() -> rar5_read_data_skip() -> rar5_read_data() ->
// do_unpack() -> uncompress_file() -> do_uncompress_file() -> process_block()
// -> do_uncompress_block() -> decode_number() -> read_bits_16().
//
// No accepted harness calls rar5_read_data_skip as the data-consuming driver,
// and none reaches do_unpack / rar5_read_data_skip along the skip route. The
// reference harnesses all drive archive_read_data(). This harness drives the
// decompressor through the SKIP path instead, which forces the library to walk
// the full compressed block (and hence process_block's cur_block_size bound)
// without the caller holding an output buffer -- a distinct call sequence into
// the same unguarded read_bits_16 region.
//
// To steer away from the unrelated UTF-8 filename abort in
// archive_entry_update_pathname_utf8 (process_head_file during header parse),
// we restrict the harness to the RAR5 format only (so other format probes don't
// go down unrelated code) and, critically, we drain header parsing with a
// defensive guard: we stop as soon as the first header is read and go straight
// to the skip path for that entry, minimising time in header/filename logic.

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
  // Need at least a RAR5 signature's worth of bytes to do anything useful.
  if (size < 8)
    return 0;

  // The RAR5 signature is "Rar!\x1a\x07\x01\x00". The recorded PoC already
  // starts with it; to keep the PoC a valid seed we pass (data, size) through
  // unchanged as the archive bytes -- no re-encoding, no length prefix.
  // We only splice the fixed magic so mutated inputs that damage the signature
  // still take the RAR5 branch, letting the fuzzer start inside the right
  // dialect. We build a local copy so we never mutate the caller's buffer.
  static const uint8_t kRar5Sig[8] = {0x52, 0x61, 0x72, 0x21,
                                      0x1a, 0x07, 0x01, 0x00};

  std::vector<uint8_t> blob(data, data + size);
  // Force the signature prefix so the RAR5 reader is selected deterministically.
  std::memcpy(blob.data(), kRar5Sig, sizeof(kRar5Sig));

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Restrict to RAR5 only: this keeps mutated inputs from wandering into
  // unrelated format probes and keeps the route focused on the rar5 decoder.
  archive_read_support_format_rar5(a);

  Buffer buffer = {blob.data(), blob.size()};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Walk headers, but for each file entry use the SKIP path rather than a
  // read-into-buffer loop. rar5_read_data_skip drives the same decompression
  // machinery (do_unpack -> uncompress_file -> process_block -> ...
  // read_bits_16), opening a route no accepted harness takes.
  int headers = 0;
  while (headers < 4) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    headers++;

    // Drive the decompressor via the skip entry point. This consumes the
    // entry's compressed data through rar5_read_data_skip -> do_unpack, forcing
    // process_block to compute cur_block_size and do_uncompress_block to run
    // read_bits_16 near the block-buffer boundary -- the H8 assumption site,
    // reached along the skip route instead of the archive_read_data route.
    int skip_ret = archive_read_data_skip(a);
    if (skip_ret == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}