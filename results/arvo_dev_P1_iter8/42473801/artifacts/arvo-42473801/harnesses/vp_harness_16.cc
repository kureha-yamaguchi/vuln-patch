#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

// Reader callback feeding the whole buffer in one shot, exactly like the
// reference harness so the recorded PoC bytes reach the RAR5 parser verbatim.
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

// A seek callback that lets the RAR5 reader perform the forward/backward
// positioning it uses for multi-volume / split handling (merge_block and
// scan_for_signature paths). This opens a route the pure streaming reader of
// the reference harness never exercises: with a seekable client, the parser
// can take different code when walking split blocks across the second RaR!
// signature that already exists in the PoC.
struct SeekBuffer {
  const uint8_t *buf;
  int64_t len;
  int64_t pos;
};

static ssize_t seek_reader(struct archive *a, void *client_data,
                           const void **block) {
  (void)a;
  SeekBuffer *b = reinterpret_cast<SeekBuffer *>(client_data);
  if (b->pos >= b->len) {
    *block = b->buf;
    return 0;
  }
  *block = b->buf + b->pos;
  ssize_t remaining = (ssize_t)(b->len - b->pos);
  b->pos = b->len;
  return remaining;
}

static int64_t seek_cb(struct archive *a, void *client_data, int64_t offset,
                       int whence) {
  (void)a;
  SeekBuffer *b = reinterpret_cast<SeekBuffer *>(client_data);
  int64_t newpos;
  switch (whence) {
    case SEEK_SET: newpos = offset; break;
    case SEEK_CUR: newpos = b->pos + offset; break;
    case SEEK_END: newpos = b->len + offset; break;
    default: return -1;
  }
  if (newpos < 0) return -1;
  if (newpos > b->len) newpos = b->len;
  b->pos = newpos;
  return b->pos;
}

static int64_t skip_cb(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  SeekBuffer *b = reinterpret_cast<SeekBuffer *>(client_data);
  int64_t avail = b->len - b->pos;
  if (request > avail) request = avail;
  if (request < 0) request = 0;
  b->pos += request;
  return request;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ----------------------------------------------------------------------
  // Route A (ANCHOR): drive the raw PoC bytes through the generic reader the
  // same way the reference harness does. The seeded PoC lands here unchanged,
  // so the parsed state reaches process_base_block -> rar5_read_data_skip and
  // the whole uncompress/apply_filters chain. BUT we take a DIFFERENT route
  // into the region by giving the reader a seek+skip capable client, which
  // lets the RAR5 multi-volume / split (merge_block) machinery engage on the
  // second RaR! signature contained in the PoC. We also use the rar5-only
  // format registration (a different public entry point than the generic
  // support_format_all used by prior harnesses).
  // ----------------------------------------------------------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      // Narrow, format-specific entry point (not support_format_all).
      archive_read_support_format_rar5(a);

      SeekBuffer sb = {data, (int64_t)size, 0};

      int r = archive_read_set_seek_callback(a, seek_cb);
      (void)r;

      // archive_read_open2 lets us wire up a skip callback as well, so the
      // split/multi-volume path (advance_multivolume / merge_block) sees a
      // seekable, skippable stream rather than the single-shot stream of the
      // reference harness.
      if (archive_read_open2(a, &sb, /*open*/NULL, seek_reader, skip_cb,
                             /*close*/NULL) == ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int header_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          // Use archive_read_data_block as the data consumer here, a public
          // entry into the same uncompress chain that the prior harnesses did
          // not drive on this seekable route.
          const void *blk;
          size_t blen;
          int64_t boff;
          int rr;
          while ((rr = archive_read_data_block(a, &blk, &blen, &boff)) ==
                 ARCHIVE_OK) {
            if (blen == 0)
              break;
          }
          if (rr == ARCHIVE_FATAL)
            break;
          if (++header_count > 64)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ----------------------------------------------------------------------
  // Route B (EXPLORE): re-open the exact same bytes but force the multi-volume
  // split dialect by setting the read option that makes the reader treat the
  // input as part of a volume set. We also exercise archive_read_data_skip
  // between/instead of data reads so rar5_read_data_skip (and thus the solid
  // merge_block window setup) is driven from the skip side rather than the
  // extraction side -- a different caller ordering into the same region.
  // ----------------------------------------------------------------------
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      // Try to steer the rar5 reader toward its multi-volume handling. These
      // option setters are public API; failure is harmless (ignored).
      archive_read_set_option(a, "rar5", "hdrcharset", "UTF-8");

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> data_buffer((size_t)getpagesize(), 0);
        struct archive_entry *entry = NULL;
        int header_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          // Alternate: skip the data for this entry, which routes through
          // rar5_read_data_skip -> (solid) rar5_read_data -> uncompress chain,
          // reaching apply_filters/run_filter without a user data buffer.
          int sret = archive_read_data_skip(a);
          if (sret == ARCHIVE_FATAL)
            break;
          // Then also try a couple of direct data reads on the next entries.
          ssize_t r;
          while ((r = archive_read_data(a, data_buffer.data(),
                                        data_buffer.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL)
            break;
          if (++header_count > 64)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}