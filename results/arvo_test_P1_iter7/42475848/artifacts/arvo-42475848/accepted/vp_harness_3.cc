#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <unistd.h>

#include "archive.h"
#include "archive_entry.h"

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

/*
 * ANCHOR: feed (data,size) to archive_read_data exactly as the reference
 * harness does, so the recorded RAR5 PoC still flows into
 * rar5_read_data -> uncompress_file -> do_uncompress_file -> push_data ->
 * push_data_ready -> update_crc -> crc32.
 *
 * EXPLORE (route H3): a second independent reader drives the SAME bytes
 * through the RAR5-specific format registration and the *skip* path via
 * archive_read_data_skip, which no accepted harness calls. That routes the
 * solid-window offset computation through rar5_read_data_skip ->
 * rar5_read_data -> uncompress_file -> do_uncompress_file with skip_mode set,
 * exercising push_data/push_data_ready's window-offset math on a different
 * entry path than plain archive_read_data.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* -------- Route A (anchor): generic read, keep reference mapping -------- */
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> db(getpagesize(), 0);
        struct archive_entry *entry;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          la_ssize_t r;
          while ((r = archive_read_data(a, db.data(), db.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  /* -------- Route B (explore H3): RAR5-specific reader + skip path -------- */
  {
    struct archive *a = archive_read_new();
    if (a) {
      /* Register ONLY the rar5 format so the solid-window state machine is
       * the code exercised here. Fall back to generic if the specific API
       * is unavailable at link time is not an option (name is public). */
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry;
        int hdr_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          /*
           * Drive the skip path: this reaches rar5_read_data_skip ->
           * rar5_read_data for solid archives, running full window
           * reconstruction in skip_mode so push_data/push_data_ready
           * compute the same (solid_offset + last_write_ptr) & window_mask
           * offsets that overflow in crc32 -- a different route than the
           * plain archive_read_data reads above.
           */
          int sret = archive_read_data_skip(a);
          if (sret == ARCHIVE_FATAL)
            break;
          if (++hdr_count > 64)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  /* -------- Route C (explore): rar5 reader with mixed read-then-skip ------ */
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> db(getpagesize(), 0);
        struct archive_entry *entry;
        int hdr_count = 0;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          /* Partially read one block, then skip the rest. This leaves
           * last_write_ptr advanced mid-entry before the skip path takes
           * over, varying the accumulated window offset fed to push_data. */
          la_ssize_t r = archive_read_data(a, db.data(), db.size());
          (void)r;
          int sret = archive_read_data_skip(a);
          if (sret == ARCHIVE_FATAL)
            break;
          if (++hdr_count > 64)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}