#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "archive.h"
#include "archive_entry.h"

// in-memory reader that hands the whole buffer over in one shot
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

// 7z signature: '7z' 0xBC 0xAF 0x27 0x1C
static const uint8_t SEVENZIP_SIG[6] = {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C};

// Drive the crafted 7z container (H5 route into slurp_central_directory->crc32)
static void run_7zip_variant(const uint8_t *data, size_t size) {
  // Assemble a 7-Zip start header region:
  //   [0..5]   signature  (6 bytes)
  //   [6..7]   version    (major, minor)
  //   [8..11]  start-header CRC (le32)   -> archive_le32dec(p+8)
  //   [12..19] next_header_offset (le64) -> archive_le64dec(p+12)
  //   [20..27] next_header_size   (le64) -> archive_le64dec(p+20)
  //   [28..31] next_header_crc    (le32) -> archive_le32dec(p+28)
  // The CRC in slurp_central_directory is computed over p+12 .. p+31 (20 bytes).
  // We leave next_header_offset / size / crc fuzzer-controlled (no clamping),
  // then append a deliberately SHORT / fuzzer-sized payload so the trusted
  // next_header_offset/size can exceed what read-ahead actually returned.

  std::vector<uint8_t> blob;
  blob.reserve(32 + size);

  // Fixed magic that makes the library commit to the 7z dialect.
  blob.insert(blob.end(), SEVENZIP_SIG, SEVENZIP_SIG + 6);

  // version bytes (controlled a little, but keep plausible 0x00 0x04)
  uint8_t ver_major = (size > 0) ? data[0] : 0x00;
  uint8_t ver_minor = (size > 1) ? data[1] : 0x04;
  blob.push_back(ver_major);
  blob.push_back(ver_minor);

  // 4 bytes start-header CRC (fuzzer controlled, placeholder-ish).
  for (int i = 0; i < 4; i++)
    blob.push_back((size > (size_t)(2 + i)) ? data[2 + i] : 0x00);

  // next_header_offset (le64) : carve from fuzz bytes, DO NOT clamp.
  for (int i = 0; i < 8; i++)
    blob.push_back((size > (size_t)(6 + i)) ? data[6 + i] : 0x00);

  // next_header_size (le64) : carve from fuzz bytes, DO NOT clamp.
  for (int i = 0; i < 8; i++)
    blob.push_back((size > (size_t)(14 + i)) ? data[14 + i] : 0x00);

  // next_header_crc (le32) : carve from fuzz bytes.
  for (int i = 0; i < 4; i++)
    blob.push_back((size > (size_t)(22 + i)) ? data[22 + i] : 0x00);

  // Remaining fuzz bytes become the (intentionally short / mutated) body that
  // the trusted next_header_offset/size may point beyond.
  if (size > 26)
    blob.insert(blob.end(), data + 26, data + size);

  struct archive *a = archive_read_new();
  if (a == NULL)
    return;

  // Force the 7-Zip format explicitly so we start inside the right dialect,
  // plus all filters so sfx-wrapped variants still resolve.
  archive_read_support_filter_all(a);
  archive_read_support_format_7zip(a);

  Buffer buffer = {blob.data(), blob.size()};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) == ARCHIVE_OK) {
    struct archive_entry *entry;
    int hdr = archive_read_next_header(a, &entry);
    if (hdr == ARCHIVE_OK) {
      // Drive the data path too: 7zip read_data also wraps crc32 over
      // length-derived regions, exercising the same "declared size within
      // buffer" assumption.
      std::vector<uint8_t> out(4096, 0);
      ssize_t r;
      int guard = 0;
      while ((r = archive_read_data(a, out.data(), out.size())) > 0) {
        if (++guard > 4096)
          break;
      }
    }
  }

  archive_read_free(a);
}

// Anchor: feed the raw bytes through the generic reader exactly like the
// reference harness, so the recorded RAR5 PoC remains a valid seed and the
// known crash site stays reachable along its original route.
static void run_anchor(const uint8_t *data, size_t size) {
  struct archive *a = archive_read_new();
  if (a == NULL)
    return;

  archive_read_support_filter_all(a);
  archive_read_support_format_all(a);

  Buffer buffer = {data, size};
  if (archive_read_open(a, &buffer, NULL, reader_callback, NULL) == ARCHIVE_OK) {
    struct archive_entry *entry;
    std::vector<uint8_t> out(getpagesize(), 0);
    int guard = 0;
    while (archive_read_next_header(a, &entry) == ARCHIVE_OK) {
      ssize_t r;
      while ((r = archive_read_data(a, out.data(), out.size())) > 0)
        ;
      if (r == ARCHIVE_FATAL)
        break;
      if (++guard > 4096)
        break;
    }
  }

  archive_read_free(a);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // New route first: the crafted 7-Zip start-header drives
  // archive_read_format_7zip_read_header -> slurp_central_directory -> crc32,
  // where next_header_offset/size/crc are trusted against the read-ahead
  // buffer length. Fuzz bytes own those fields with no clamping, so a
  // truncated-but-large-declared header can push the CRC/consume region past
  // the actually-available bytes (H5 sibling of the RAR5 window over-read).
  run_7zip_variant(data, size);

  // Anchor: original RAR5 / generic path so the recorded PoC remains valid.
  run_anchor(data, size);

  return 0;
}