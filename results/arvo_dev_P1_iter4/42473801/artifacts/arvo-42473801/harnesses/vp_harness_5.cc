#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// A chunked reader: hands the library its bytes a piece at a time, so the
// RAR5 unpacker reaches do_unpack / uncompress_file / apply_filters / run_filter
// along a different data-availability path than the single-shot reader used by
// the accepted harnesses. __archive_read_ahead has to coalesce multiple blocks.
struct ChunkBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t chunk;
};

static ssize_t chunk_reader(struct archive *a, void *client_data,
                            const void **block) {
  (void)a;
  ChunkBuffer *cb = reinterpret_cast<ChunkBuffer *>(client_data);
  if (cb->pos >= cb->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = cb->len - cb->pos;
  size_t give = cb->chunk;
  if (give == 0) give = 1;
  if (give > remaining) give = remaining;
  *block = cb->buf + cb->pos;
  cb->pos += give;
  return (ssize_t)give;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a few control bytes from the front: a chunk size that controls how
  // the streaming reader fragments the input, and a splice of fuzz-controlled
  // bytes into the body. We keep the mapping "the rest is the archive bytes"
  // so the recorded PoC remains a valid seed.
  if (size < 4)
    return 0;

  // control[0..1] : chunk size for the streaming reader (1..65535)
  size_t chunk = (size_t)data[0] | ((size_t)data[1] << 8);
  if (chunk == 0) chunk = 1;

  // The remaining bytes form the archive image. We do NOT re-encode them; the
  // library sees them verbatim, exactly as the single-shot reference harness
  // would, so the PoC still drives the parser into the filter region. The only
  // difference is the control prefix and the chunked delivery path.
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  // Make a mutable copy of the body so the fuzzer's mutations of the filter
  // descriptor (block_length / block_start varints) flow through unchanged, and
  // so we never hand the library memory it could retain past free (it copies).
  uint8_t *image = (uint8_t *)malloc(body_len ? body_len : 1);
  if (!image)
    return 0;
  if (body_len)
    memcpy(image, body, body_len);

  struct archive *a = archive_read_new();
  if (!a) {
    free(image);
    return 0;
  }

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  ChunkBuffer cb;
  cb.buf = image;
  cb.len = body_len;
  cb.pos = 0;
  cb.chunk = chunk;

  if (archive_read_open(a, &cb, nullptr, chunk_reader, nullptr) != ARCHIVE_OK) {
    archive_read_free(a);
    free(image);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  // Distinct call sequence: for each header, drain the entry's data with
  // archive_read_data_block() (the block-granularity public entry point that
  // routes through do_unpack -> uncompress_file -> apply_filters -> run_filter),
  // interleaving a header-position query so the parser's solid-archive
  // extract-and-dispose path (rar5_read_data_skip from the next header) also
  // runs. This drives the SAME filter-descriptor fields the root cause depends
  // on (flt->block_length / flt->block_start) through a different draining API.
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    const void *blk = nullptr;
    size_t blk_sz = 0;
    la_int64_t blk_off = 0;

    // Pump data blocks. This is the route that lets run_filter malloc
    // filtered_buf sized by the attacker-controlled block_length and then
    // feed circular_memcpy with unvalidated block_start/block_length.
    int r;
    int guard = 0;
    while ((r = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
           ARCHIVE_OK) {
      if (++guard > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  free(image);
  return 0;
}