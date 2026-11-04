#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

// A seekable reader: exposes the whole buffer in one shot but also supports
// skip/seek so the rar5 reader's read_ahead / consume / advance_multivolume
// machinery can rewind and re-read, exercising merge_block paths differently
// than a single-shot reader would.
ssize_t reader_cb(struct archive *a, void *client_data, const void **block) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (b->pos >= b->len) {
    *block = nullptr;
    return 0;
  }
  *block = b->buf + b->pos;
  ssize_t remaining = static_cast<ssize_t>(b->len - b->pos);
  b->pos = b->len;
  return remaining;
}

int64_t skip_cb(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  if (request < 0)
    return 0;
  size_t avail = (b->pos <= b->len) ? (b->len - b->pos) : 0;
  int64_t skip = request;
  if (static_cast<uint64_t>(skip) > avail)
    skip = static_cast<int64_t>(avail);
  b->pos += static_cast<size_t>(skip);
  return skip;
}

int64_t seek_cb(struct archive *a, void *client_data, int64_t offset,
                int whence) {
  (void)a;
  Buffer *b = reinterpret_cast<Buffer *>(client_data);
  int64_t newpos;
  switch (whence) {
    case SEEK_SET:
      newpos = offset;
      break;
    case SEEK_CUR:
      newpos = static_cast<int64_t>(b->pos) + offset;
      break;
    case SEEK_END:
      newpos = static_cast<int64_t>(b->len) + offset;
      break;
    default:
      return ARCHIVE_FATAL;
  }
  if (newpos < 0)
    newpos = 0;
  if (static_cast<uint64_t>(newpos) > b->len)
    newpos = static_cast<int64_t>(b->len);
  b->pos = static_cast<size_t>(newpos);
  return newpos;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve a one-byte mode selector from the very last byte so PoC mutations
  // can flip strategy without disturbing the leading RAR5 signature/header
  // that makes the seed valid. The seed itself keeps its original bytes-to-API
  // mapping: (data, size) is handed to the reader verbatim, no re-encoding.
  uint8_t mode = data[size - 1];

  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  // Register rar5 specifically so mutations that break the generic format
  // sniffers still reach the rar5 decompressor region we care about.
  archive_read_support_format_rar5(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size, 0};

  // Open with skip + seek callbacks so merge_block / advance_multivolume
  // (multi-volume handling) have the seekable backing they probe for — a
  // route the single-shot reference reader never gives the rar5 code.
  if (archive_read_open2(a, &buffer, nullptr, reader_cb, skip_cb, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }
  archive_read_set_seek_callback(a, seek_cb);

  std::vector<uint8_t> scratch(getpagesize() ? getpagesize() : 4096, 0);

  int headers = 0;
  while (headers < 64) {
    struct archive_entry *entry = nullptr;
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;
    headers++;

    // Primary NEW ROUTE: drive the parsed rar5 state through the *skip* path
    // (archive_read_data_skip -> rar5_read_data_skip -> rar5_read_data ->
    //  do_unpack -> uncompress_file -> ... -> decode_number -> read_bits_16).
    // This reaches the same under-fuzzed decompression region as the original
    // crash but via rar5_read_data_skip, which no accepted harness calls.
    if ((mode & 0x03) == 0) {
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
      continue;
    }

    if ((mode & 0x03) == 1) {
      // Alternate route: pull data blocks directly, then skip the remainder.
      // archive_read_data_block feeds the same uncompress machinery but
      // leaves the entry partially consumed, so the subsequent skip drives
      // rar5_read_data_skip over a mid-stream state.
      const void *blk = nullptr;
      size_t blk_sz = 0;
      int64_t blk_off = 0;
      int dret;
      int guard = 0;
      while (guard++ < 4096 &&
             (dret = archive_read_data_block(a, &blk, &blk_sz, &blk_off)) ==
                 ARCHIVE_OK) {
        if (blk_sz == 0)
          break;
      }
      if (dret == ARCHIVE_FATAL)
        break;
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
      continue;
    }

    // Remaining modes: the classic read path (anchor), so the recorded PoC
    // still reaches read_bits_16 through archive_read_data as its first act,
    // but interleaved with skips on later entries to vary the state machine.
    la_ssize_t r;
    int guard = 0;
    while (guard++ < 4096 &&
           (r = archive_read_data(a, scratch.data(), scratch.size())) > 0) {
    }
    if (r == ARCHIVE_FATAL)
      break;

    if (mode & 0x04) {
      int sret = archive_read_data_skip(a);
      if (sret == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}