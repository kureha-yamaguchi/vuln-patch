#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// In-memory reader feeding the whole constructed buffer at once.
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
  // Need some bytes to splice into the controlling fields.
  if (size < 16)
    return 0;

  // The RAR5 signature. Keeps the format dispatcher anchored on rar5 so
  // the reference PoC (which also begins with "Rar!\x1a\x07\x01\x00")
  // remains a valid seed after our prefix passthrough.
  static const uint8_t rar5_marker[8] = {
      0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00};

  // Decide, from the fuzz input, whether to prepend our synthetic solid
  // main-archive header prefix or to pass the bytes through unchanged.
  // When the input already looks like a RAR5 stream (the seeded PoC), we
  // pass it through verbatim so the bytes-to-API mapping is preserved; the
  // fuzzer's mutations will then sometimes flip into the "build container"
  // branch and explore the solid-state path with carved fields.
  std::vector<uint8_t> container;

  bool looks_rar5 = (size >= 8 && memcmp(data, rar5_marker, 8) == 0);

  if (looks_rar5) {
    // Anchor route: feed the (data,size) through unchanged, exactly as the
    // reference harness does, so the recorded PoC remains valid.
    container.assign(data, data + size);
  } else {
    // Explore route: synthesize a RAR5 container header that sets the
    // main-archive SOLID flag, then splice the raw fuzz bytes into the
    // positions that carry window size / unpacked size / block sizes.
    //
    // We emit: marker + a minimal main-archive base block whose flags
    // request a solid volume, followed by the fuzz payload which the rar5
    // reader will interpret as file headers and compressed blocks. We do
    // NOT clamp the window/unpacked/offset fields — the fuzzer owns them
    // through the payload tail, which is the whole point of H3.
    container.insert(container.end(), rar5_marker,
                     rar5_marker + sizeof(rar5_marker));

    // Build a crude main-archive header block. RAR5 base block layout:
    //   [CRC32 (4 bytes)] [vint header_size] [vint header_type]
    //   [vint header_flags] ... [type-specific fields]
    // header_type for main archive = 1. We take the archive flags and the
    // "extra area" sizing bytes straight from the fuzz input so the solid
    // flag and companion state are fuzzer-controlled.
    //
    // vint encoding: 7 bits per byte, high bit = continuation. All our
    // small values fit in one byte.

    // stored CRC of the header (ignored for routing, must be present).
    uint8_t hdr_crc[4] = {data[0], data[1], data[2], data[3]};

    // Header body we will size with a vint afterwards.
    std::vector<uint8_t> body;
    body.push_back(0x01);                 // header_type = MAIN
    // header_flags: let fuzzer drive, but ensure "extra area" bit choice
    // and reserved bits come from input.
    body.push_back(data[4]);              // header_flags (vint, 1 byte)
    // archive flags vint: bit 0 (0x01) = VOLUME, bit 3 (0x08) = SOLID.
    // Force SOLID so do_uncompress_file takes the solid branch; mix in
    // fuzzer bits for the rest.
    uint8_t arch_flags = (uint8_t)((data[5] & 0x7F) | 0x08);
    body.push_back(arch_flags);

    // header_size is a vint that precedes the body. Encode body length.
    uint8_t hsize = (uint8_t)(body.size() & 0x7F);

    container.insert(container.end(), hdr_crc, hdr_crc + 4);
    container.push_back(hsize);
    container.insert(container.end(), body.begin(), body.end());

    // Append the remaining fuzz bytes as the stream of FILE headers and
    // compressed blocks. Offset past the bytes we already consumed for
    // header fields; the rest carries per-entry unpacked_size, window
    // size and block idx fields that H3 trusts.
    container.insert(container.end(), data + 6, data + size);
  }

  if (container.empty())
    return 0;

  struct archive *a = archive_read_new();
  if (a == NULL)
    return 0;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {container.data(), container.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) !=
      ARCHIVE_OK) {
    archive_read_free(a);
    return 0;
  }

  struct archive_entry *entry;
  int header_count = 0;

  // NEW ROUTE: instead of looping archive_read_data() (the accepted set's
  // path), drive each entry through archive_read_data_block() directly and
  // alternate with archive_read_data_skip(). Both reach rar5_read_data via
  // different wrappers; data_block avoids the archive_read_data memcpy/zero
  // padding path, and data_skip routes through rar5_read_data_skip ->
  // do_unpack -> uncompress_file -> do_uncompress_file in skip_mode, which
  // forces full solid-window processing while discarding output — the exact
  // solid-state accumulation H3 is about.
  while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
    if (++header_count > 64)
      break;

    // Alternate the exploration mode based on the entry index so the solid
    // window is driven through both consume paths across entries.
    if (header_count & 1) {
      // Pull decompressed blocks explicitly; this reaches do_uncompress_file
      // through do_unpack for the solid stream.
      for (int iter = 0; iter < 4096; ++iter) {
        const void *block = NULL;
        size_t blen = 0;
        int64_t off = 0;
        int r = archive_read_data_block(a, &block, &blen, &off);
        if (r == ARCHIVE_EOF || r < ARCHIVE_OK)
          break;
        if (blen == 0 && r == ARCHIVE_OK) {
          // No progress; avoid spinning forever.
          break;
        }
      }
    } else {
      // Skip path: forces full solid-window processing in skip_mode,
      // exercising the last_write_ptr / solid_offset accumulation that
      // feeds push_window_data -> push_data -> push_data_ready -> update_crc.
      int r = archive_read_data_skip(a);
      if (r == ARCHIVE_FATAL)
        break;
    }
  }

  archive_read_free(a);
  return 0;
}