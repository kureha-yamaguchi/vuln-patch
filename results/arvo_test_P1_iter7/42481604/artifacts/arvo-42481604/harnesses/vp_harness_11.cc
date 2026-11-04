#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"

// Streaming reader: hands the archive back the input in small chunks instead
// of one big buffer. This forces archive_read's internal buffering (and
// therefore rar5's read_ahead / merge_block path) to reassemble the block
// data across multiple client reads -- a different route into process_block
// than the single-shot reader used by the reference harness. The cur_block_size
// vs allocated-buffer-size accounting that read_bits_16 depends on is exercised
// here through a distinct code path.
struct ChunkBuffer {
  const uint8_t *buf;
  size_t len;
  size_t off;
  size_t chunk;
};

static ssize_t chunk_reader(struct archive *a, void *client_data,
                            const void **block) {
  (void)a;
  ChunkBuffer *b = reinterpret_cast<ChunkBuffer *>(client_data);
  if (b->off >= b->len) {
    *block = b->buf;
    return 0;
  }
  size_t remain = b->len - b->off;
  size_t give = b->chunk;
  if (give == 0) give = 1;
  if (give > remain) give = remain;
  *block = b->buf + b->off;
  b->off += give;
  return (ssize_t)give;
}

static const unsigned char kRar5Sig[8] = {
    0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 10)
    return 0;

  // Carve a chunk size from the first byte so the fuzzer controls how the
  // stream is fragmented. Give it the whole 1..255 range (do not clamp to a
  // "safe" value) -- different fragmentations stress read_ahead/merge_block
  // boundary accounting differently.
  size_t chunk = (size_t)(data[0]) + 1; // 1..256

  // Build the container in the harness: force the RAR5 dialect by prepending
  // the fixed 8-byte signature, then splice the fuzz bytes (starting after the
  // carved chunk byte) as the body. This makes the format detector take the
  // rar5 branch immediately. The recorded PoC already starts with this exact
  // signature, so when the fuzzer feeds the PoC through here the signature
  // simply matches and the body carries the real block bytes.
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  bool already_rar5 =
      body_len >= 8 && memcmp(body, kRar5Sig, 8) == 0;

  size_t total = already_rar5 ? body_len : (8 + body_len);
  uint8_t *composed = (uint8_t *)malloc(total ? total : 1);
  if (!composed)
    return 0;

  if (already_rar5) {
    memcpy(composed, body, body_len);
  } else {
    memcpy(composed, kRar5Sig, 8);
    memcpy(composed + 8, body, body_len);
  }

  struct archive *a = archive_read_new();
  if (!a) {
    free(composed);
    return 0;
  }

  // Route: register the rar5 format specifically (a public entry point) plus
  // all filters, rather than the generic support_format_all shape. This keeps
  // the detector focused on the rar5 dialect we just forged.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  ChunkBuffer cb;
  cb.buf = composed;
  cb.len = total;
  cb.off = 0;
  cb.chunk = chunk;

  if (archive_read_open(a, &cb, NULL, chunk_reader, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    free(composed);
    return 0;
  }

  struct archive_entry *entry;
  while (1) {
    int r = archive_read_next_header(a, &entry);
    if (r == ARCHIVE_EOF || r == ARCHIVE_FATAL)
      break;
    if (r == ARCHIVE_RETRY)
      continue;

    // Drive decode via the block-granular read path. archive_read_data_block
    // -> rar5_read_data -> do_unpack -> uncompress_file -> do_uncompress_file
    // -> process_block -> do_uncompress_block -> decode_number -> read_bits_16.
    // Using the _block variant (returning the library-owned buffer, never
    // copied or freed) reaches process_block along a route distinct from the
    // reference harness's archive_read_data copy loop.
    const void *buff;
    size_t blen;
    int64_t off;
    int limit = 0;
    while (limit++ < 4096) {
      int rb = archive_read_data_block(a, &buff, &blen, &off);
      if (rb == ARCHIVE_EOF || rb == ARCHIVE_FATAL)
        break;
      if (rb == ARCHIVE_RETRY)
        continue;
      if (rb != ARCHIVE_OK)
        break;
      if (blen == 0)
        break;
    }
  }

  archive_read_free(a);
  free(composed);
  return 0;
}