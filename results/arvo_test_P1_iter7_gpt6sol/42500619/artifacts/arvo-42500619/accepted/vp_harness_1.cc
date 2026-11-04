#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char> &b, size_t at, uint16_t value) {
  b[at] = static_cast<unsigned char>(value);
  b[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char> &b, size_t at, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    b[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 60000)
    return 0;

  // Preserve the reference target's direct mapping for the recorded PoC.
  ExifData *original =
      exif_data_new_from_data(data, static_cast<unsigned int>(size));
  if (original)
    exif_data_unref(original);

  if (size < 64)
    return 0;

  // A little-endian EXIF container with IFD0 Make="Canon" and an EXIF-IFD
  // MakerNote. The MakerNote begins at byte 68 with its two-byte tag count.
  const size_t note_size = size - 14;
  std::vector<unsigned char> exif(68 + note_size, 0);
  const unsigned char header[] = {
      'E', 'x', 'i', 'f', 0, 0, 'I', 'I', 42, 0, 8, 0, 0, 0};
  std::memcpy(exif.data(), header, sizeof(header));

  put16(exif, 14, 2);          // IFD0 entry count
  put16(exif, 16, 0x010f);     // Make
  put16(exif, 18, 2);          // ASCII
  put32(exif, 20, 6);
  put32(exif, 24, 38);         // TIFF-relative offset of "Canon\0"
  put16(exif, 28, 0x8769);     // EXIF IFD pointer
  put16(exif, 30, 4);          // LONG
  put32(exif, 32, 1);
  put32(exif, 36, 44);         // TIFF-relative EXIF IFD offset
  std::memcpy(exif.data() + 44, "Canon", 6);

  put16(exif, 50, 1);          // EXIF IFD entry count
  put16(exif, 52, 0x927c);     // MakerNote
  put16(exif, 54, 7);          // UNDEFINED
  put32(exif, 56, static_cast<uint32_t>(note_size));
  put32(exif, 60, 62);         // TIFF-relative MakerNote offset

  // The PoC supplies a count of one at bytes 14-15. Preserve that count
  // and the following fuzzed directory/payload, then explicitly expose a
  // fuzz-controlled format, component count, and value offset in entry one.
  std::memcpy(exif.data() + 68, data + 14, note_size);
  std::memcpy(exif.data() + 72, data + 22, 2);  // Entry format
  std::memcpy(exif.data() + 74, data + 24, 4);  // Components
  std::memcpy(exif.data() + 78, data + 60, 4);  // Value offset

  ExifData *canon = exif_data_new_from_data(
      exif.data(), static_cast<unsigned int>(exif.size()));
  if (canon) {
    ExifMnoteData *note = exif_data_get_mnote_data(canon);
    if (note) {
      const int count = exif_mnote_data_count(note);
      for (int i = 0; i < count; ++i) {
        char value[1024];
        exif_mnote_data_get_value(note, i, value, sizeof(value));
      }
    }
    exif_data_unref(canon);
  }
  return 0;
}