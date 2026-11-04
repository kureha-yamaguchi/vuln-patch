#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"

// Reader callback that mirrors the reference harness byte-to-API mapping:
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

// H3 route: decode_code_length length-code decode path.
//
// We reach the rar5 decoder through the public archive_read API, but we open a
// NEW ROUTE compared with the accepted set:
//   - we register ONLY the rar5 format (not support_format_all), avoiding the
//     duplicate-registration teardown SEGV in get_context;
//   - we additionally drive the data-block entry point (archive_read_data_block)
//     and the skip entry point (archive_read_data_skip) around the anchored
//     archive_read_data call, exercising rar5_read_data / rar5_read_data_skip /
//     do_unpack paths that the generic reference harness does not combine.
//
// The fuzzer owns the compressed bit bytes that drive how many length bits
// decode_code_length consumes off the (possibly short) block buffer, so a
// crafted literal in the >=262 range can push the shared bit cursor past the
// block end -- the same unchecked in_addr+N assumption as the recorded crash,
// but reached through the length-code decode callee rather than the literal
// decode in do_uncompress_block's loop guard.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the RAR5 signature-sized input to be meaningful.
  if (size < 8)
    return 0;

  // ANCHOR: feed the fuzz bytes to the API exactly as the reference harness
  // does -- no length prefix, no re-encoding, the entire (data,size) is the
  // archive image. The recorded PoC starts with "Rar!\x1a\x07\x01\x00" (the
  // RAR5 signature) so it flows straight into the rar5 reader. We do not
  // hard-code or splice the magic because the PoC already carries it; forcing
  // it here would break mutated inputs that explore other headers.

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Only register the rar5 format. This keeps us on the decode path and avoids
  // the unrelated duplicate-registration / half-initialised teardown SEGV.
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);

  struct archive_entry *entry = NULL;
  int header_count = 0;

  while (header_count < 64) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    header_count++;

    // Choose, from the entry's low byte position in the stream (via size), a
    // mix of decode entry points so the fuzzer explores several routes into the
    // same bit-reader region. We alternate per header to cover both the
    // block-granular data path and the full read path, as well as the skip
    // path that drives rar5_read_data_skip -> rar5_read_data -> do_unpack.
    int mode = header_count & 3;

    if (mode == 0) {
      // Block-granular decode: rar5_read_data via archive_read_data_block.
      const void *blk = NULL;
      size_t blk_sz = 0;
      la_int64_t off = 0;
      int r;
      int iters = 0;
      while ((r = archive_read_data_block(a, &blk, &blk_sz, &off)) ==
             ARCHIVE_OK) {
        if (++iters > 4096)
          break;
        if (blk_sz == 0)
          break;
      }
      // fall through regardless
    } else if (mode == 1) {
      // Skip entry: drives rar5_read_data_skip which still decodes the stream.
      archive_read_data_skip(a);
    } else {
      // ANCHOR call: the exact decode path the recorded PoC exercises,
      // archive_read_data -> rar5_read_data -> ... -> do_uncompress_block ->
      // decode_code_length -> read_bits_16. The PoC crashes here on the
      // vulnerable build; mutated inputs explore the length-code variant.
      la_ssize_t r;
      int iters = 0;
      while ((r = archive_read_data(a, data_buffer.data(),
                                    data_buffer.size())) > 0) {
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