#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// H7 route: drive the recorded PoC (and its mutations) through the RAR5
// reader using a DISTINCT public entry configuration:
//   - archive_read_support_format_rar5() : register ONLY the rar5 reader
//     directly (the accepted harnesses use archive_read_support_format_all),
//     so the library starts inside the right dialect immediately.
//   - archive_read_next_header2() with a caller-owned archive_entry, a
//     public entry point the generic reference harness does not drive this way.
//
// The byte-to-API mapping for the PoC is kept IDENTICAL to the reference
// harness: the full (data,size) buffer is handed to the reader via an
// in-memory source, with no prefix consumed and no re-encoding. The
// window-size varint and filter offsets that H7 cares about live inside the
// RAR5 container bytes themselves, so letting libFuzzer mutate the whole
// buffer is exactly what varies init_unpack's declared window size and the
// downstream filter block_start/block_length.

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
  if (size == 0)
    return 0;

  // --- Route A: RAR5-only reader, driven via archive_read_next_header2 and a
  //     caller-owned entry. This is a new combination of public entry points
  //     for this region and reaches rar5_read_header -> process_base_block ->
  //     rar5_read_data_skip -> ... -> init_unpack / do_uncompress_file along
  //     the same bytes-to-API mapping as the reference harness. ---
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Distinct public entry: register ONLY the rar5 format. If this build
      // lacks it, fall through gracefully (the call simply returns non-OK).
      archive_read_support_format_rar5(a);
      archive_read_support_filter_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = archive_entry_new();
        if (entry) {
          std::vector<uint8_t> data_buffer((size_t)getpagesize(), 0);
          // archive_read_next_header2 fills a caller-owned entry: a public
          // entry point the accepted harnesses do not drive for this region.
          while (archive_read_next_header2(a, entry) == ARCHIVE_OK) {
            la_ssize_t r;
            while ((r = archive_read_data(a, data_buffer.data(),
                                          data_buffer.size())) > 0)
              ;
            if (r == ARCHIVE_FATAL)
              break;
            // Explicitly exercise the skip path (extract-and-dispose for
            // solid archives -> rar5_read_data_skip) between headers.
            if (archive_read_data_skip(a) == ARCHIVE_FATAL)
              break;
            archive_entry_clear(entry);
          }
          archive_entry_free(entry);
        }
      }
      archive_read_free(a);
    }
  }

  // --- Route B: anchor. Reproduce the reference harness's exact byte-to-API
  //     mapping so the seeded PoC still reaches the known crash site on the
  //     vulnerable build (and so this harness explores from there on fixed
  //     builds). Generic format/filter registration, in-memory open. ---
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_all(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        std::vector<uint8_t> data_buffer((size_t)getpagesize(), 0);
        struct archive_entry *entry;
        while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
          la_ssize_t r;
          while ((r = archive_read_data(a, data_buffer.data(),
                                        data_buffer.size())) > 0)
            ;
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}