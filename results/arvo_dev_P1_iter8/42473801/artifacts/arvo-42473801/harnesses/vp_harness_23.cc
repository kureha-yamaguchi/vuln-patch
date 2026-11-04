#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct MemSource {
  const uint8_t *buf;
  size_t len;
  int64_t pos;
  int served;
};

// Read callback: serve the whole buffer from current pos once per position.
ssize_t mem_read(struct archive *a, void *client_data, const void **block) {
  (void)a;
  MemSource *s = reinterpret_cast<MemSource *>(client_data);
  if (s->pos < 0 || (size_t)s->pos >= s->len) {
    *block = nullptr;
    return 0;
  }
  *block = s->buf + s->pos;
  ssize_t avail = (ssize_t)(s->len - (size_t)s->pos);
  s->pos = (int64_t)s->len; // consumed to end for this block
  return avail;
}

// Seek callback: this is the NEW route element. RAR5 multi-volume /
// scan_for_signature paths and consume() exercise seeking; registering a
// real seek callback drives __archive_read_* through a different branch
// than the memory-only reader used by accepted harnesses.
int64_t mem_seek(struct archive *a, void *client_data, int64_t offset,
                 int whence) {
  (void)a;
  MemSource *s = reinterpret_cast<MemSource *>(client_data);
  int64_t newpos;
  switch (whence) {
    case SEEK_SET: newpos = offset; break;
    case SEEK_CUR: newpos = s->pos + offset; break;
    case SEEK_END: newpos = (int64_t)s->len + offset; break;
    default: return ARCHIVE_FATAL;
  }
  if (newpos < 0) newpos = 0;
  if ((uint64_t)newpos > (uint64_t)s->len) newpos = (int64_t)s->len;
  s->pos = newpos;
  return newpos;
}

int64_t mem_skip(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  MemSource *s = reinterpret_cast<MemSource *>(client_data);
  if (request < 0) return 0;
  int64_t avail = (int64_t)s->len - s->pos;
  if (avail < 0) avail = 0;
  if (request > avail) request = avail;
  s->pos += request;
  return request;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // ---- Route A: open2 + seek callback + data_block drain ----
  // This is the distinct public-API composition. We register the RAR5
  // format explicitly (so FILTER_DELTA descriptors are parsed), attach a
  // seek callback, open via archive_read_open2, and drain decompressed
  // output through archive_read_data_block -- a different consumer than
  // archive_read_data, reaching rar5_read_data / apply_filters via a
  // separate virtual-dispatch path.
  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Only RAR5 so the fuzzer's energy stays on the targeted decoder and the
  // FILTER_DELTA sibling branch of run_filter.
  archive_read_support_format_rar5(a);
  archive_read_support_filter_all(a);

  // Optional RAR option path (public API not in the main loop harness):
  // harmless if unknown to the format; exercises archive_read_set_option.
  archive_read_set_option(a, "rar5", "hdrcharset", nullptr);

  MemSource src;
  src.buf = data;
  src.len = size;
  src.pos = 0;
  src.served = 0;

  // Register the seek callback BEFORE open -- the new route element.
  archive_read_set_seek_callback(a, mem_seek);

  int r = archive_read_open2(a, &src,
                             /*open*/ nullptr,
                             mem_read,
                             mem_skip,
                             /*close*/ nullptr);
  if (r != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;
  int headers = 0;
  while (headers < 64) {
    int hr = archive_read_next_header(a, &entry);
    if (hr == ARCHIVE_EOF || hr == ARCHIVE_FATAL)
      break;
    if (hr != ARCHIVE_OK && hr != ARCHIVE_WARN)
      break;
    headers++;

    // Drain via archive_read_data_block (block API) -- this pulls data
    // through rar5_read_data -> do_unpack -> uncompress_file ->
    // do_uncompress_file -> apply_filters -> run_filter, where a
    // FILTER_DELTA descriptor routes into run_delta_filter (H1). The
    // untrusted block_start/block_length carried in the stream are what
    // this route stresses.
    const void *blk = nullptr;
    size_t blen = 0;
    int64_t off = 0;
    int dr;
    int iters = 0;
    while ((dr = archive_read_data_block(a, &blk, &blen, &off)) == ARCHIVE_OK) {
      // Oracle: a correct decoder must never report a block whose declared
      // offset+length is negative or wraps; these are integer relations a
      // sanitizer does not check and that a window/length confusion in the
      // filter path could expose through the public output.
      if (off < 0) {
        fprintf(stderr,
                "[oracle:neg_offset] data_block returned negative offset %lld\n",
                (long long)off);
        std::abort();
      }
      int64_t end = off + (int64_t)blen;
      if ((int64_t)blen > 0 && end < off) {
        fprintf(stderr,
                "[oracle:offset_overflow] off=%lld len=%zu wraps\n",
                (long long)off, blen);
        std::abort();
      }
      if (++iters > 4096)
        break;
    }
    if (dr == ARCHIVE_FATAL)
      break;

    // Also exercise the skip path (solid-archive re-extraction route into
    // rar5_read_data_skip) for entries we did not fully drain.
    if (dr != ARCHIVE_EOF)
      archive_read_data_skip(a);
  }

  archive_read_free(a);
  return 0;
}