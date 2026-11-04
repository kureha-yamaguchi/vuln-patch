#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader used so the whole fuzz buffer is fed as one block.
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

// RAR5 8-byte signature: "Rar!" 0x1a 0x07 0x01 0x00
static const uint8_t rar5_sig[8] = {0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We build a solid RAR5 container scaffold so the library parses a
  // HEAD_SERVICE record (process_head_service), whose remaining compressed
  // bytes in a solid archive force rar5_read_data_skip -> rar5_read_data ->
  // do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters ->
  // run_filter -> run_e8e9_filter -> circular_memcpy.
  //
  // Rather than hand-encode an entire valid container (CRC gates in
  // process_base_block would reject it), we take the most direct and robust
  // route: splice the fuzz-controlled body AFTER a fixed RAR5 signature, so
  // the fuzzer's mutations of the recorded PoC (which already carries the
  // solid HEAD_MAIN + HEAD_SERVICE + filter layout) drive the field values
  // that matter (filter block_start / block_length), while we keep the
  // signature stable so execution always starts inside the RAR5 reader.
  //
  // To keep the recorded PoC valid as a seed, if the input already begins
  // with the RAR5 signature we pass it through verbatim; otherwise we prepend
  // the signature. Either way the fuzz bytes own every header/field/CRC
  // downstream of the magic.

  if (size < 1)
    return 0;

  std::vector<uint8_t> container;

  bool has_sig = (size >= sizeof(rar5_sig) &&
                  memcmp(data, rar5_sig, sizeof(rar5_sig)) == 0);

  if (has_sig) {
    // Seed PoC and its mutations: use as-is so the solid HEAD_MAIN /
    // HEAD_SERVICE / filter block layout is preserved exactly.
    container.assign(data, data + size);
  } else {
    // Starting inside the right dialect: fixed magic, then fuzz-owned body.
    container.reserve(sizeof(rar5_sig) + size);
    container.insert(container.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
    container.insert(container.end(), data, data + size);
  }

  // ---- Route A: the new entry point / option set ----
  // Register ONLY the rar5 format (not support_format_all), register no
  // filters-by-default beyond raw, and drive the service-skip path by
  // alternating next_header and the explicit data-skip API. This exercises
  // archive_read_data_skip as a real route into rar5_read_data_skip /
  // process_head_service, distinct from the generic read_data drain.
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_format_rar5(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr_count = 0;
        int r;
        while ((r = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          if (++hdr_count > 64)
            break;
          // Explicitly skip the entry's data. In a solid archive this calls
          // rar5_read_data_skip, which extracts-and-disposes, driving
          // apply_filters/run_filter/run_e8e9_filter/circular_memcpy — the
          // same window-bound assumption but reached via the skip route and
          // (for HEAD_SERVICE entries) via process_head_service.
          int s = archive_read_data_skip(a);
          if (s == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // ---- Route B: drain via read_data to reach the same region through the
  // uncompress_file path differently, so if Route A's state didn't trigger
  // the extraction (e.g. HEAD_FILE vs HEAD_SERVICE ordering), the direct
  // data drain still reaches run_filter. Uses a fresh archive to avoid
  // touching library-owned state from Route A. ----
  {
    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_format_rar5(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = NULL;
        int hdr_count = 0;
        std::vector<uint8_t> sink(65536, 0);
        int hr;
        while ((hr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          if (++hdr_count > 64)
            break;
          ssize_t r;
          int drains = 0;
          while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
            if (++drains > 4096)
              break;
          }
          if (r == ARCHIVE_FATAL)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}