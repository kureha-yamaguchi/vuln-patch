#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// Reader callback mirroring the reference harness: hand the whole buffer once.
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

// This harness opens a DIFFERENT route into the update_crc / push_data region.
//
// The reference harness only ever drains entries with archive_read_data(),
// which keeps rar->skip_mode == 0 for the whole stream.  Here we drive the
// same parsed RAR5 state through archive_read_data_skip() as well, which lands
// in rar5_read_data_skip() -> do_unpack() -> uncompress_file() ->
// do_uncompress_file() -> push_window_data() -> push_data() -> push_data_ready()
// -> update_crc().  In skip mode the skip_mode flag flips the branch taken
// inside update_crc() and changes which push_data_ready() path runs, so the
// same bytes reach crc32() along a path the archive_read_data-only harness
// never walks.  We interleave skip and read across entries so that solid-stream
// window side effects accumulate differently between invocations.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // First byte selects the per-entry interleaving pattern; the rest of the
  // bytes are fed to the parser verbatim (same bytes-to-API mapping as the
  // reference harness, so the recorded PoC remains a valid seed).
  const uint8_t mode = data[0];

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) != ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  std::vector<uint8_t> data_buffer(getpagesize(), 0);

  struct archive_entry *entry;
  unsigned entry_index = 0;

  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    // Decide, per entry, how to consume it.  The pattern cycles through:
    //   0: skip entirely (pure rar5_read_data_skip path)
    //   1: read a bit, then skip the rest (mixed read/skip -> skip_mode flip)
    //   2: read fully (the original archive_read_data path, keeps PoC alive)
    //   3: skip, then attempt a read afterwards (re-entrant use)
    unsigned choice = (mode + entry_index) & 0x3;
    entry_index++;

    switch (choice) {
      case 0: {
        // Route-in: rar5_read_data_skip(), which sets skip_mode and still
        // runs full uncompression for solid streams -> update_crc() in
        // skip_mode.
        int r = archive_read_data_skip(a);
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 1: {
        // Partial read, then skip the remainder.  This leaves the unpacker
        // mid-stream and then forces the skip path to finish it, exercising a
        // different last_write_ptr / last_offset relationship in push_data().
        la_ssize_t r = archive_read_data(a, data_buffer.data(),
                                         data_buffer.size());
        if (r == ARCHIVE_FATAL)
          goto done;
        int rs = archive_read_data_skip(a);
        if (rs == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 2: {
        // The original full-drain path (anchors the recorded PoC).
        la_ssize_t r;
        while ((r = archive_read_data(a, data_buffer.data(),
                                      data_buffer.size())) > 0)
          ;
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
      case 3: {
        // Skip, then attempt an extra read on the (now consumed) entry to
        // probe re-entrant use of the finalized state.
        int rs = archive_read_data_skip(a);
        if (rs == ARCHIVE_FATAL)
          goto done;
        la_ssize_t r = archive_read_data(a, data_buffer.data(),
                                         data_buffer.size());
        if (r == ARCHIVE_FATAL)
          goto done;
        break;
      }
    }
  }

done:
  archive_read_free(a);
  return 0;
}