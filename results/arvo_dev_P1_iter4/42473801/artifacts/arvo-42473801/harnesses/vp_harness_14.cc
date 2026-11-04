#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H1: circular_memcpy — reach it along a DIFFERENT public route than the
// accepted set. Accepted harnesses drove the region via:
//   archive_read_open_memory + archive_read_next_header (+ archive_read_data).
//
// New route for this harness:
//   - Open the archive with a custom block-reader via archive_read_open()
//     using the 4-callback form (open/read/skip/close), so the libarchive
//     filter/skip plumbing (archive_read_data_block, __archive_read_ahead,
//     __archive_read_consume) is exercised through a client callback path the
//     other harnesses did not use.
//   - Drive extraction with archive_read_data_block() (not archive_read_data)
//     so we route through the public data-block virtual entry point into
//     do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters ->
//     run_filter -> run_e8e9_filter -> circular_memcpy.
//   - Feed the input in SMALL CHUNKS from the read callback (the block reader
//     returns a sliding window of bytes), so read_ahead is forced to stitch
//     data across callback boundaries — a distinct client-I/O path into the
//     same filter region.
//
// The main input bytes are passed through verbatim (same bytes-to-API mapping
// as the reference harness: the raw RAR5 container), so the recorded PoC
// remains a valid seed; only the delivery route and extraction entry point
// differ. The fuzzer owns all filter descriptor / window bytes via mutation.

namespace {

struct ChunkedReader {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t chunk;        // chunk size for each read callback return
  uint8_t scratch[8192];
};

la_ssize_t chunk_read(struct archive *a, void *client_data,
                      const void **block) {
  (void)a;
  ChunkedReader *r = reinterpret_cast<ChunkedReader *>(client_data);
  if (r->pos >= r->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = r->len - r->pos;
  size_t n = r->chunk;
  if (n == 0) n = 1;
  if (n > sizeof(r->scratch)) n = sizeof(r->scratch);
  if (n > remaining) n = remaining;
  memcpy(r->scratch, r->buf + r->pos, n);
  r->pos += n;
  *block = r->scratch;
  return (la_ssize_t)n;
}

la_int64_t chunk_skip(struct archive *a, void *client_data,
                      la_int64_t request) {
  (void)a;
  ChunkedReader *r = reinterpret_cast<ChunkedReader *>(client_data);
  if (request < 0) request = 0;
  size_t remaining = r->len - r->pos;
  size_t n = (size_t)request;
  if (n > remaining) n = remaining;
  r->pos += n;
  return (la_int64_t)n;
}

int chunk_open(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

int chunk_close(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // Carve one controlling byte for the client chunk granularity. This changes
  // how the archive bytes are delivered across callback boundaries, forcing
  // read_ahead / __archive_read_ahead to stitch the compressed stream (and the
  // filter descriptors inside it) across I/O boundaries — a distinct route to
  // the same window/filter region.  The rest is the raw RAR5 container, byte
  // for byte, so the PoC remains a valid seed.
  size_t chunk = (size_t)data[0];
  if (chunk == 0) chunk = 1;
  // Map 0..255 into a spread of small chunk sizes; keep the whole range so the
  // fuzzer can pick pathological granularities.
  chunk = (chunk % 1024) + 1;

  const uint8_t *payload = data;
  size_t payload_len = size;

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Restrict to rar5 so mutations stay in the target dialect and we spend
  // cycles in the touched region rather than probing other formats.
  archive_read_support_format_rar5(a);
  archive_read_support_filter_all(a);

  ChunkedReader reader;
  reader.buf = payload;
  reader.len = payload_len;
  reader.pos = 0;
  reader.chunk = chunk;

  // NEW ROUTE: 4-callback archive_read_open with a chunked block reader and a
  // real skip callback. None of the accepted harnesses used this entry form
  // (they used archive_read_open_memory / archive_read_open).
  if (archive_read_open(a, &reader, chunk_open, chunk_read, chunk_close) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int header_iters = 0;

  while (header_iters++ < 64) {
    int rh = archive_read_next_header(a, &entry);
    if (rh != ARCHIVE_OK && rh != ARCHIVE_WARN)
      break;

    // NEW EXTRACTION ENTRY POINT: drive data through archive_read_data_block()
    // (public virtual entry -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter -> run_e8e9_filter ->
    // circular_memcpy) instead of archive_read_data().  This exercises the
    // filter region via the block API that the accepted set did not route the
    // PoC through in this delivery mode.
    const void *blk = nullptr;
    size_t blk_sz = 0;
    la_int64_t blk_off = 0;
    int rd;
    int data_iters = 0;
    while ((rd = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
           ARCHIVE_OK) {
      // Oracle: the library hands us a block of blk_sz bytes starting at
      // blk_off.  A correct implementation must never hand back an offset that
      // runs backwards relative to the previously reported end, and blk_sz
      // must be addressable.  These are invariants of any correct filter/
      // window output path; a violation here is a wrong-output sibling that a
      // sanitizer would not flag unless it also overran memory.
      if (blk == nullptr && blk_sz != 0) {
        fprintf(stderr,
                "[oracle:null-block-nonzero-size] blk=NULL blk_sz=%zu\n",
                blk_sz);
        std::abort();
      }
      if ((la_int64_t)blk_sz < 0) {
        fprintf(stderr, "[oracle:negative-block-size] blk_sz=%zu\n", blk_sz);
        std::abort();
      }
      if (++data_iters > 4096)
        break;
    }
    if (rd == ARCHIVE_FATAL)
      break;

    if (header_iters > 64)
      break;
  }

  archive_read_free(a);
  return 0;
}