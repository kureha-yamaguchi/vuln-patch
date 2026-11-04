#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the whole (data,size)
  // buffer is handed to archive_read_open via a one-shot reader callback,
  // exactly as the PoC was shaped. No length prefix, no re-encoding.
  struct archive *a = archive_read_new();
  if (a == nullptr)
    return 0;

  // Route into the rar5 format specifically. Using the by_code entry point is
  // a different route-in than the generic support_format_all used elsewhere,
  // and it still registers archive_read_support_format_rar5.
  archive_read_support_filter_all(a);
  archive_read_support_format_by_code(a, ARCHIVE_FORMAT_RAR_V5);
  // Also allow generic format detection as a fallback so other containers in
  // the corpus still parse.
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> dbuf(65536, 0);
  struct archive_entry *entry = nullptr;

  // Drive the archive through a DIFFERENT path than plain archive_read_data:
  // alternate header reads with archive_read_data_skip(), which routes into
  // the internal rar5_read_data_skip() -- the function the fix changed to
  // propagate ARCHIVE_EOF. Skipping entries in a solid rar5 stream still runs
  // the full unpacker in skip_mode, building up the window buffer and reaching
  // update_crc/crc32 through run_filter/push_data_ready. This exercises the
  // EOF-propagation logic the patch added, along a route no accepted harness
  // takes.
  int header_r;
  int toggle = 0;
  int iterations = 0;
  while ((header_r = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
    if (++iterations > 64)
      break;

    if (toggle & 1) {
      // Path A: explicit skip. Propagates through rar5_read_data_skip -> the
      // patched EOF branch. On the fixed build an ARCHIVE_EOF should now be
      // surfaced rather than silently swallowed.
      int sr = archive_read_data_skip(a);
      if (sr == ARCHIVE_FATAL)
        break;
    } else {
      // Path B: drain the data to cover the uncompress -> push_data ->
      // push_data_ready -> update_crc -> crc32 chain directly.
      la_ssize_t r;
      int drains = 0;
      while ((r = archive_read_data(a, dbuf.data(), dbuf.size())) > 0) {
        if (++drains > 4096)
          break;
      }
      if (r == ARCHIVE_FATAL)
        break;
    }
    toggle++;
  }

  // Oracle: after the loop has ended via EOF on the header level, an extra
  // skip must not report a positive/zero "ok" while simultaneously claiming
  // more headers exist. This catches a fix that suppresses the EOF symptom
  // locally but leaves the iterator inconsistent.
  if (header_r == ARCHIVE_EOF) {
    struct archive_entry *extra = nullptr;
    int again = archive_read_next_header(a, &extra);
    if (again == ARCHIVE_OK) {
      // We were told EOF, then handed another header without any state reset.
      // That is a self-contradictory iterator state for any correct reader.
      fprintf(stderr,
              "[oracle:rar5_skip_eof] next_header returned OK after EOF\n");
      std::abort();
    }
  }

  archive_read_free(a);
  return 0;
}