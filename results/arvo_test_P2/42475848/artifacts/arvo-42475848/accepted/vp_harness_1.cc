#include <stddef.h>
#include <stdint.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback feeding the fuzz input to libarchive in one shot,
// mirroring the project's own reference harness so the recorded RAR5
// PoC remains a valid seed (same bytes-to-API mapping, no re-encoding).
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
  // Direct route into the rar5 unpacker / CRC path: register ONLY the
  // rar5 format so the fuzzer's energy is concentrated on the patched
  // region (process_head_file / init_window_mask -> do_uncompress_file
  // -> push_data -> push_data_ready -> update_crc -> crc32), and drive
  // archive_read_data to actually walk that call graph.
  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  // Narrow the format set to rar5 to take the most direct route first;
  // leave filter support broad so compressed RAR5 wrappers still parse.
  archive_read_support_filter_all(a);
  archive_read_support_format_rar5(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> out(4096, 0);
  struct archive_entry *entry = NULL;

  // Walk every header and fully drain its data. Draining data is what
  // pulls execution through rar5_read_data -> uncompress_file ->
  // do_uncompress_file -> push_window_data -> push_data ->
  // push_data_ready -> update_crc -> crc32, i.e. the crashing chain.
  // The sibling we're after sits in that same chain with a window_mask
  // / window_size mismatch across multiple entries, so we deliberately
  // keep reading subsequent headers after errors on earlier ones
  // (as long as read_next_header still makes progress).
  for (int hdr = 0; hdr < 16; ++hdr) {
    int rh = archive_read_next_header(a, &entry);
    if (rh == ARCHIVE_EOF || rh == ARCHIVE_FATAL)
      break;

    // Drain the entry body; both ARCHIVE_OK and warnings keep us going.
    ssize_t r;
    int guard = 0;
    while ((r = archive_read_data(a, out.data(), out.size())) > 0) {
      if (++guard > 100000)
        break;
    }
    if (r == ARCHIVE_FATAL)
      break;
    // On ARCHIVE_EOF / ARCHIVE_WARN for this entry, continue to the next
    // header: solid-stream state (window buffers) persists across entries,
    // which is exactly the cross-entry condition the patch touched.
  }

  archive_read_free(a);
  return 0;
}