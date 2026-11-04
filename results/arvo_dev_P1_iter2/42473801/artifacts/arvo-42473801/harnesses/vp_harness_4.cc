#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

// A chunked reader: hands the archive back small slices of the input instead
// of the whole buffer at once. This forces libarchive's __archive_read_ahead /
// consume machinery to refill across callback boundaries, exercising the
// read_ahead / consume path feeding process_base_block -> rar5_read_data_skip
// differently from the single-shot reference reader.
struct ChunkedBuffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
  size_t chunk;
};

static ssize_t chunked_reader(struct archive *a, void *client_data,
                              const void **block) {
  (void)a;
  ChunkedBuffer *b = reinterpret_cast<ChunkedBuffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  size_t remaining = b->len - b->pos;
  size_t give = b->chunk;
  if (give == 0) give = 1;
  if (give > remaining) give = remaining;
  *block = b->buf + b->pos;
  b->pos += give;
  return (ssize_t)give;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a chunk size from the first byte, then treat the whole input as the
  // archive payload. We do NOT strip the length byte from the payload: the
  // recorded PoC is a valid RAR5 stream from byte 0, so we keep it intact as
  // the payload and only read the chunk-size hint without consuming it from
  // the stream (we pass the full (data,size) as the archive bytes).
  size_t chunk = 4096;
  if (size >= 1) {
    // Map first byte onto a modest chunk size so small inputs get split.
    chunk = (size_t)data[0] * 3 + 1;
  }

  // -------- Route A: restricted-format (rar5-only) open, driven by
  // archive_read_data_block (a different public read entry than the reference
  // harness's archive_read_data). This reaches do_unpack / uncompress_file /
  // apply_filters / run_filter / run_e8e9_filter through a distinct public
  // call, and skips via archive_read_data_skip between headers which drives
  // process_base_block -> rar5_read_data_skip. --------
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Only register the rar format family and no decompression filters, so
      // dispatch goes straight to the rar5 reader without filter wrappers in
      // front, a different registration path than support_format_all.
      archive_read_support_format_rar5(a);
      archive_read_support_format_rar(a);
      archive_read_support_filter_none(a);

      ChunkedBuffer cb = {data, size, 0, chunk};
      if (archive_read_open(a, &cb, nullptr, chunked_reader, nullptr) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = nullptr;
        int hdr;
        int guard = 0;
        while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          if (++guard > 4096) break;

          // Drive uncompression through archive_read_data_block instead of
          // archive_read_data: this is the block-oriented public read path
          // into do_unpack -> uncompress_file -> apply_filters.
          const void *b = nullptr;
          size_t bs = 0;
          la_int64_t off = 0;
          int r;
          int inner = 0;
          while ((r = archive_read_data_block(a, &b, &bs, &off)) ==
                 ARCHIVE_OK) {
            if (++inner > 8192) break;
            if (bs == 0) break;
          }
          if (r == ARCHIVE_FATAL) break;

          // Explicitly skip remaining data for this entry, forcing the next
          // archive_read_next_header to run rar5_read_data_skip over any
          // leftover bytes (the skip-mode solid-archive extraction path that
          // feeds the filter region in the crash stack).
          if (archive_read_data_skip(a) == ARCHIVE_FATAL) break;
        }
      }
      archive_read_free(a);
    }
  }

  // -------- Route B: full-format open but driven purely by repeated
  // archive_read_data_skip, with NO archive_read_data calls. In solid
  // archives rar5_read_data_skip extracts-and-discards each block, which runs
  // the full uncompress_file / apply_filters / run_filter chain. Driving it
  // only through skips (never through read_data) is a call order no accepted
  // harness uses. We use the single-shot reader here to vary buffering. --------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_format_all(a);
      archive_read_support_filter_all(a);

      // Single-shot reader via a trivial chunked buffer with chunk == size.
      ChunkedBuffer cb = {data, size, 0, size ? size : 1};
      if (archive_read_open(a, &cb, nullptr, chunked_reader, nullptr) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = nullptr;
        int hdr;
        int guard = 0;
        while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          if (++guard > 4096) break;

          // Metamorphic / consistency oracle: the uncompressed size reported
          // for the entry must not be negative. A negative size here would
          // indicate corrupted bookkeeping in the header/size tracking that
          // feeds the filter block-length computations (block_length,
          // write_ptr) used by run_filter/circular_memcpy.
          if (archive_entry_size_is_set(entry)) {
            la_int64_t sz = archive_entry_size(entry);
            if (sz < 0) {
              fprintf(stderr,
                      "[oracle:neg-entry-size] archive_entry_size returned "
                      "%lld\n",
                      (long long)sz);
              std::abort();
            }
          }

          // Only skip; never read_data. This routes straight into
          // rar5_read_data_skip for every entry.
          int sr = archive_read_data_skip(a);
          if (sr == ARCHIVE_FATAL) break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}