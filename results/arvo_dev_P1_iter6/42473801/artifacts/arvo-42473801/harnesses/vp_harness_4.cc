#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

namespace {

struct Buffer {
  const uint8_t *buf;
  size_t len;
};

ssize_t reader_callback(struct archive *a, void *client_data,
                        const void **block) {
  (void)a;
  Buffer *buffer = reinterpret_cast<Buffer *>(client_data);
  *block = buffer->buf;
  ssize_t len = (ssize_t)buffer->len;
  buffer->len = 0;
  return len;
}

// Drive the archive via archive_read_data_block (a different public data path
// than the reference harness's archive_read_data). This routes through
// use_data -> do_unpack -> uncompress_file -> apply_filters for solid
// rar5 archives, and the header walk itself routes HEAD_SERVICE blocks through
// process_head_service -> rar5_read_data_skip -> uncompress_file -> apply_filters.
void drive_via_data_block(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  struct archive_entry *entry = NULL;
  int header_count = 0;
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Pull data blocks directly. For solid rar5 archives this forces
    // do_unpack -> uncompress_file -> apply_filters -> run_filter on the
    // current entry, which is the filter-application region under test.
    const void *b = NULL;
    size_t bs = 0;
    la_int64_t off = 0;
    int r;
    int block_count = 0;
    while ((r = archive_read_data_block(a, &b, &bs, &off)) == ARCHIVE_OK) {
      if (++block_count > 4096)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;

    // Also explicitly request a skip. For solid archives this re-enters
    // rar5_read_data_skip (the same skip-via-extract path that applies
    // filters during subsequent header reads).
    if (archive_read_data_skip(a) == ARCHIVE_FATAL)
      break;
  }

  archive_read_free(a);
}

// Secondary driver biased toward the HEAD_SERVICE route into apply_filters:
// re-run the same bytes but let the header loop walk service blocks that
// trigger rar5_read_data_skip -> uncompress_file. We keep the exact same
// bytes->API mapping (raw data/size, in-memory reader) so the recorded PoC
// remains a valid seed.
void drive_via_next_header(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (!a) return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return;
  }

  // Use a separately allocated entry object to exercise the
  // archive_read_next_header2 public entry on each iteration.
  struct archive_entry *entry = archive_entry_new();
  if (!entry) {
    archive_read_free(a);
    return;
  }

  int header_count = 0;
  while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;
    // Do NOT consume the data here; leaving unprocessed data forces the next
    // archive_read_next_header2 call to invoke archive_read_data_skip ->
    // rar5_read_data_skip, which for solid archives extracts and runs
    // apply_filters -> run_filter on each pending block (the H5 route).
  }

  archive_entry_free(entry);
  archive_read_free(a);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (4u * 1024u * 1024u))
    return 0;

  // Route 1: public data-block path (forces apply_filters via do_unpack on
  // the current entry, a path the accepted set drives via archive_read_data
  // rather than archive_read_data_block + explicit skip).
  drive_via_data_block(data, size);

  // Route 2: header-walk with deliberately unconsumed data, which drives the
  // skip-via-extract path (process_base_block/process_head_service ->
  // rar5_read_data_skip -> uncompress_file -> apply_filters) across every
  // HEAD_FILE/HEAD_SERVICE block, using the archive_read_next_header2 entry.
  drive_via_next_header(data, size);

  return 0;
}