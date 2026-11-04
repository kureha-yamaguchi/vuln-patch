#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"

// Reader callback matching the reference harness: hand over the whole buffer
// in one shot, then report EOF.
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

// ---------------------------------------------------------------------------
// H4: run_filter — RAR5 with a filter descriptor whose block_length disagrees
// with the amount of data actually produced in the decompression window.
//
// Route into the region:
//   This harness drives the RAR5 reader explicitly and, unlike the accepted
//   set, it exercises the archive_read_data_skip() public entry point as the
//   primary driver (which reaches rar5_read_data_skip -> rar5_read_data ->
//   do_unpack -> uncompress_file -> do_uncompress_file -> apply_filters ->
//   run_filter). It also only registers the RAR5 format (not support_format_all
//   together with an explicit rar5 registration), avoiding the double
//   registration that caused the earlier teardown SEGV.
//
// Byte-to-API mapping: the whole (data, size) buffer is passed to
// archive_read_open as the single reader block, exactly like the reference
// harness. The PoC bytes are therefore fed verbatim, so the recorded crash
// remains reachable while the new driver opens a distinct route.
// ---------------------------------------------------------------------------

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // --- Primary route: open the raw bytes directly and drive via skip ---------
  {
    struct archive *a = archive_read_new();
    if (a) {
      // Register only filters + the RAR5 format (no support_format_all), so
      // teardown cleans up exactly one copy of the format state.
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {data, size};
      if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = nullptr;
        int hdr;
        int guard = 0;
        while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          // Drive the solid-skip extraction path through the public
          // archive_read_data_skip() entry point. For a solid RAR5 archive,
          // this forces the library to *extract* (not merely skip) remaining
          // data, driving uncompress_file -> apply_filters -> run_filter ->
          // run_e8e9_filter / circular_memcpy with the file-controlled
          // block_length / block_start fields.
          int sk = archive_read_data_skip(a);
          if (sk == ARCHIVE_FATAL || sk == ARCHIVE_EOF)
            break;
          if (++guard > 4096)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  // --- Secondary route: build a RAR5 container prefix in the harness ---------
  // Splice the fuzz bytes after a fixed RAR5 signature so the library starts
  // inside the right dialect even when the mutated bytes have drifted from a
  // valid header. The signature (8 bytes) is the canonical RAR5 magic.
  // We give the fuzzer the whole remaining range as the compressed-stream /
  // filter-descriptor payload (block_length var-ints included), so it can
  // explore block_length values that violate the window-coverage assumption.
  {
    static const uint8_t rar5_sig[8] = {
        0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

    std::vector<uint8_t> container;
    container.reserve(sizeof(rar5_sig) + size);
    container.insert(container.end(), rar5_sig, rar5_sig + sizeof(rar5_sig));
    // Append the fuzz bytes verbatim as the body following the signature.
    container.insert(container.end(), data, data + size);

    struct archive *a = archive_read_new();
    if (a) {
      archive_read_support_filter_all(a);
      archive_read_support_format_rar5(a);

      Buffer buffer = {container.data(), container.size()};
      if (archive_read_open(a, &buffer, nullptr, reader_callback, nullptr) ==
          ARCHIVE_OK) {
        struct archive_entry *entry = nullptr;
        int hdr;
        int guard = 0;
        std::vector<uint8_t> sink(65536, 0);
        while ((hdr = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
          // Alternate between actually reading data (do_unpack path) and
          // skipping (solid extraction path), so both callers of
          // rar5_read_data / apply_filters are exercised on the same parsed
          // state.
          ssize_t r;
          while ((r = archive_read_data(a, sink.data(), sink.size())) > 0) {
            if (++guard > 65536)
              break;
          }
          if (r == ARCHIVE_FATAL)
            break;
          if (++guard > 65536)
            break;
        }
      }
      archive_read_free(a);
    }
  }

  return 0;
}