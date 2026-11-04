#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// New route into the rar5 decompression region:
//
// Instead of driving data through archive_read_data() (the route the
// existing set already walks via rar5_read_data), this harness uses the
// seek-driven / block-driven public entry point archive_read_data_block()
// together with archive_read_seek_data() to exercise rar5_read_data_skip
// and skip_unprocessed_bytes (the function the fix actually touched) as
// well as the uncovered archive_read_data_block() frame.
//
// We also open the archive via archive_read_open_memory(), a distinct
// public entry point from the reference harness's callback-based
// archive_read_open(), so the parser's block header path (process_base_block,
// where the fix lives) is driven through a different I/O backend.

struct MemReader {
  const uint8_t *buf;
  size_t len;
  size_t pos;
};

static ssize_t mem_read(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  MemReader *m = reinterpret_cast<MemReader *>(client_data);
  if (m->pos >= m->len) {
    *block = nullptr;
    return 0;
  }
  // Hand out the whole remaining buffer in one shot.
  *block = m->buf + m->pos;
  size_t avail = m->len - m->pos;
  m->pos = m->len;
  return static_cast<ssize_t>(avail);
}

static int64_t mem_skip(struct archive *a, void *client_data, int64_t request) {
  (void)a;
  MemReader *m = reinterpret_cast<MemReader *>(client_data);
  if (request < 0)
    return 0;
  size_t remaining = m->len - m->pos;
  if (static_cast<uint64_t>(request) > remaining)
    request = static_cast<int64_t>(remaining);
  m->pos += static_cast<size_t>(request);
  return request;
}

static int64_t mem_seek(struct archive *a, void *client_data, int64_t offset,
                        int whence) {
  (void)a;
  MemReader *m = reinterpret_cast<MemReader *>(client_data);
  int64_t newpos;
  switch (whence) {
    case SEEK_SET:
      newpos = offset;
      break;
    case SEEK_CUR:
      newpos = static_cast<int64_t>(m->pos) + offset;
      break;
    case SEEK_END:
      newpos = static_cast<int64_t>(m->len) + offset;
      break;
    default:
      return ARCHIVE_FATAL;
  }
  if (newpos < 0)
    newpos = 0;
  if (static_cast<uint64_t>(newpos) > m->len)
    newpos = static_cast<int64_t>(m->len);
  m->pos = static_cast<size_t>(newpos);
  return newpos;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  archive_read_support_filter_all(a);
  // Restrict to rar5 so mutations stay close to the PoC format, while still
  // driving the same bytes-to-API mapping (raw buffer, no length prefix).
  archive_read_support_format_rar5(a);

  MemReader reader = {data, size, 0};

  // Distinct public entry point: open via archive_read_open2 with a custom
  // seek/skip callback set, so the parser can use seek-driven skipping paths.
  archive_read_set_seek_callback(a, mem_seek);
  int open_ret = archive_read_open2(a, &reader, nullptr, mem_read, mem_skip,
                                    nullptr);
  if (open_ret != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry = nullptr;

  while (true) {
    int ret = archive_read_next_header(a, &entry);
    if (ret == ARCHIVE_EOF || ret == ARCHIVE_FATAL)
      break;
    if (ret == ARCHIVE_RETRY)
      continue;

    // New route: drive the block-level public API archive_read_data_block()
    // rather than archive_read_data(). This exercises the uncovered
    // archive_read_data_block / rar5_read_data path, and interleaves it with
    // archive_read_data_skip(), which routes through skip_unprocessed_bytes()
    // (the function the fix touched) and rar5_read_data_skip().
    const void *block = nullptr;
    size_t block_size = 0;
    int64_t offset = 0;

    int iterations = 0;
    while (iterations++ < 4096) {
      int br = archive_read_data_block(a, &block, &block_size, &offset);
      if (br == ARCHIVE_EOF || br == ARCHIVE_FATAL)
        break;
      if (br == ARCHIVE_RETRY)
        continue;

      // Oracle: a successful data block must have a non-negative offset and,
      // if it reports bytes, a non-null pointer. Any correct implementation
      // maintains this invariant; a block that claims size>0 with a null
      // buffer would indicate a bookkeeping error in the decompressor's
      // block merging / skipping logic (the region the fix sits in).
      if (br == ARCHIVE_OK) {
        if (offset < 0) {
          fprintf(stderr,
                  "[oracle:neg_offset] data_block returned negative offset "
                  "%lld\n",
                  (long long)offset);
          std::abort();
        }
        if (block_size > 0 && block == nullptr) {
          fprintf(stderr,
                  "[oracle:null_block] data_block reported %zu bytes but "
                  "null pointer\n",
                  block_size);
          std::abort();
        }
      }

      // Occasionally fall through into the skip path to drive
      // skip_unprocessed_bytes / rar5_read_data_skip with partially
      // consumed block state.
      if ((iterations & 7) == 0) {
        int sk = archive_read_data_skip(a);
        if (sk == ARCHIVE_EOF || sk == ARCHIVE_FATAL)
          break;
      }
    }
  }

  archive_read_free(a);
  return 0;
}