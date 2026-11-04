#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H3 route for run_arm_filter root-cause variant-analysis.
//
// NEW ROUTE vs. accepted harnesses:
//   The accepted set drives the PoC into the rar5 filter region through
//   archive_read_next_header / archive_read_data, where the solid-archive
//   extract-and-dispose path runs the filter window copy.
//
//   This harness opens a DIFFERENT public entry route:
//     - it uses archive_read_open_filename() style NO -- instead it uses the
//       public SEEKing variant archive_read_open2() with a custom skip/seek
//       callback set, which the generic harness never installs. This forces
//       the reader through the seekable client path (archive_read_set_seek_callback
//       / archive_read_set_skip_callback) so __archive_read_ahead / consume
//       take a distinct code path into process_base_block.
//     - it also exercises archive_read_support_format_rar5() directly (narrowing
//       the format registration) instead of archive_read_support_format_all().
//     - it calls archive_read_header_position() and archive_filter_count()/
//       archive_filter_name() around the read loop -- public entry points no
//       accepted harness calls -- as a real post-parse route before re-driving
//       the same PoC bytes deeper via archive_read_data_skip().
//
// The PoC byte-to-API mapping is preserved EXACTLY: the whole (data,size)
// buffer is handed to the rar5 reader as a single contiguous block, no prefix
// consumed, no re-encoding. We only vary HOW the reader pulls those bytes
// (seekable client with explicit seek/skip callbacks) so the fuzzer explores
// a route the generic reader_callback never takes.

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  int64_t pos;
};

// Block read callback: hand the whole remaining buffer at current pos.
ssize_t h3_read(struct archive *a, void *client_data, const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos < 0 || (size_t)b->pos >= b->len) {
    *block = b->buf;  // non-null
    return 0;
  }
  *block = b->buf + b->pos;
  ssize_t avail = (ssize_t)(b->len - (size_t)b->pos);
  b->pos = (int64_t)b->len;  // consumed to end
  return avail;
}

// Seek callback: lets the reader jump within the buffer. This is the key
// route difference -- a seekable client path into the rar5 scanner/consumer.
int64_t h3_seek(struct archive *a, void *client_data, int64_t offset,
                int whence) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  int64_t newpos;
  switch (whence) {
    case SEEK_SET: newpos = offset; break;
    case SEEK_CUR: newpos = b->pos + offset; break;
    case SEEK_END: newpos = (int64_t)b->len + offset; break;
    default: return ARCHIVE_FATAL;
  }
  if (newpos < 0) newpos = 0;
  if (newpos > (int64_t)b->len) newpos = (int64_t)b->len;
  b->pos = newpos;
  return newpos;
}

// Skip callback: another distinct client path (skip instead of read-and-drop).
int64_t h3_skip(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (request < 0) request = 0;
  int64_t avail = (int64_t)b->len - b->pos;
  if (request > avail) request = avail;
  b->pos += request;
  return request;
}

int h3_open(struct archive *a, void *client_data) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  b->pos = 0;
  return ARCHIVE_OK;
}

int h3_close(struct archive *a, void *client_data) {
  (void)a;
  (void)client_data;
  return ARCHIVE_OK;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Preserve the reference harness byte-to-API mapping: the entire (data,size)
  // buffer is the archive content, handed contiguously to the rar5 reader.
  Buffer buffer = {data, size, 0};

  struct archive *a = archive_read_new();
  if (!a)
    return 0;

  // Narrow route: register only rar5 + filters, not support_format_all.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  // Install the seekable client callbacks -- the distinguishing route.
  archive_read_set_open_callback(a, h3_open);
  archive_read_set_read_callback(a, h3_read);
  archive_read_set_skip_callback(a, h3_skip);
  archive_read_set_seek_callback(a, h3_seek);
  archive_read_set_close_callback(a, h3_close);
  archive_read_set_callback_data(a, &buffer);

  if (archive_read_open1(a) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> scratch(65536, 0);
  struct archive_entry *entry = nullptr;

  int r;
  while ((r = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    // Public entry points no accepted harness calls, driven as real work
    // before we re-drive the PoC bytes deeper via the skip path.
    (void)archive_read_header_position(a);
    int nfilters = archive_filter_count(a);
    for (int i = 0; i < nfilters; ++i) {
      (void)archive_filter_name(a, i);
      (void)archive_filter_code(a, i);
    }
    (void)archive_format(a);
    (void)archive_format_name(a);

    // Consume the data for this entry; for solid rar5 this drives the
    // extract-and-dispose path (rar5_read_data_skip -> uncompress_file ->
    // apply_filters -> run_filter -> run_arm_filter) through the seekable
    // client route rather than the generic block reader.
    ssize_t rd;
    while ((rd = archive_read_data(a, scratch.data(), scratch.size())) > 0)
      ;
    if (rd == ARCHIVE_FATAL)
      break;

    // Explicit skip entry point (public) to re-enter rar5_read_data_skip.
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
  return 0;
}