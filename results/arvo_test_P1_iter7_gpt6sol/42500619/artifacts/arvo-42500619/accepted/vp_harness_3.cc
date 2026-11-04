#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

namespace {

void put16(std::vector<unsigned char>& bytes, size_t offset, unsigned int value) {
  bytes[offset] = static_cast<unsigned char>(value);
  bytes[offset + 1] = static_cast<unsigned char>(value >> 8);
}

void put32(std::vector<unsigned char>& bytes, size_t offset, unsigned int value) {
  for (unsigned int i = 0; i < 4; ++i)
    bytes[offset + i] = static_cast<unsigned char>(value >> (8 * i));
}

void put_entry(std::vector<unsigned char>& bytes, size_t offset,
               unsigned int tag, unsigned int format,
               unsigned int count, unsigned int value) {
  put16(bytes, offset, tag);
  put16(bytes, offset + 2, format);
  put32(bytes, offset + 4, count);
  put32(bytes, offset + 8, value);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 32) {
    // Offsets in the TIFF directories are relative to the TIFF header at 6.
    constexpr size_t kExifIfd = 70;
    constexpr size_t kMake = 102;
    constexpr size_t kNote = 134;
    constexpr size_t kMaxPayload = 4096;

    const size_t payload_size = std::min(size - 32, kMaxPayload);
    const size_t note_size = 26 + payload_size;
    std::vector<unsigned char> exif(kNote + note_size, 0);

    std::memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);  // IFD0.

    put16(exif, 14, 2);
    put_entry(exif, 16, 0x010f, 2, 9, kMake - 6);       // Make.
    put_entry(exif, 28, 0x8769, 4, 1, kExifIfd - 6);    // EXIF IFD.
    std::memcpy(exif.data() + kMake, "FUJIFILM", 9);

    put16(exif, kExifIfd, 1);
    put_entry(exif, kExifIfd + 2, 0x927c, 7,
              static_cast<unsigned int>(note_size), kNote - 6);

    std::memcpy(exif.data() + kNote, "FUJIFILM", 8);
    // The recorded seed supplies displacement 12 and tag count 1. Both
    // fields remain unrestricted four-byte/two-byte fuzz-controlled values.
    std::memcpy(exif.data() + kNote + 8, data + 24, 4);
    std::memcpy(exif.data() + kNote + 12, data + 14, 2);

    // First Fuji directory record: tag, format, components, value offset.
    // The remaining fuzz bytes supply further records and referenced data.
    std::memcpy(exif.data() + kNote + 14, data + 14, 2);
    std::memcpy(exif.data() + kNote + 16, data + 22, 2);
    std::memcpy(exif.data() + kNote + 18, data + 24, 4);
    std::memcpy(exif.data() + kNote + 22, data + 28, 4);
    if (payload_size)
      std::memcpy(exif.data() + kNote + 26, data + 32, payload_size);

    // Exercise Fuji MakerNote parsing and its parsed-value save path before
    // the original PoC can crash in the Apple loader.
    ExifData *fuji = exif_data_new_from_data(
        exif.data(), static_cast<unsigned int>(exif.size()));
    if (fuji) {
      unsigned char *saved = nullptr;
      unsigned int saved_size = 0;
      exif_data_save_data(fuji, &saved, &saved_size);
      free(saved);
      exif_data_unref(fuji);
    }
  }

  // Preserve the reference target's unmodified bytes-to-API mapping.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image)
    exif_data_unref(image);
  return 0;
}