#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& b, size_t at, uint16_t value) {
  b[at] = static_cast<unsigned char>(value);
  b[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char>& b, size_t at, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    b[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise Canon's parse-then-save route before the anchored call: the
  // recorded Apple PoC crashes during that call on the vulnerable build.
  if (size >= 32 && size <= 4096) {
    const size_t payload_size = size - 32;
    std::vector<unsigned char> exif(86 + payload_size, 0);

    std::memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);   // IFD0, relative to the TIFF header.

    put16(exif, 14, 2);   // IFD0: Make and ExifIFDPointer.
    put16(exif, 16, 0x010f);
    put16(exif, 18, 2);
    put32(exif, 20, 6);
    put32(exif, 24, 38);  // "Canon\0" at absolute offset 44.

    put16(exif, 28, 0x8769);
    put16(exif, 30, 4);
    put32(exif, 32, 1);
    put32(exif, 36, 44);  // EXIF IFD at absolute offset 50.
    std::memcpy(exif.data() + 44, "Canon", 6);

    put16(exif, 50, 1);
    put16(exif, 52, 0x927c);  // MakerNote.
    put16(exif, 54, 7);       // UNDEFINED.
    put32(exif, 56, static_cast<uint32_t>(18 + payload_size));
    put32(exif, 60, 62);      // MakerNote at absolute offset 68.

    put16(exif, 68, 1);       // One Canon MakerNote directory entry.
    put16(exif, 70, 0x0010);
    // Preserve the full fuzz-controlled format, component count and value
    // offset, including invalid and overflowing combinations.
    std::memcpy(exif.data() + 72, data + 22, 2);
    std::memcpy(exif.data() + 74, data + 24, 4);
    std::memcpy(exif.data() + 78, data + 28, 4);
    if (payload_size)
      std::memcpy(exif.data() + 86, data + 32, payload_size);

    ExifData *canon = exif_data_new_from_data(
        exif.data(), static_cast<unsigned int>(exif.size()));
    if (canon) {
      ExifMnoteData *note = exif_data_get_mnote_data(canon);
      if (note) {
        unsigned char *saved = nullptr;
        unsigned int saved_size = 0;
        exif_mnote_data_save(note, &saved, &saved_size);
        free(saved);
      }
      exif_data_unref(canon);
    }
  }

  // Keep the reference harness's unmodified bytes-to-API mapping for the PoC.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image)
    exif_data_unref(image);
  return 0;
}