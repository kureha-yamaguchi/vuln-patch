#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& b, size_t at, unsigned int v) {
  b[at] = static_cast<unsigned char>(v);
  b[at + 1] = static_cast<unsigned char>(v >> 8);
}

static void put32(std::vector<unsigned char>& b, size_t at, unsigned int v) {
  for (unsigned int i = 0; i < 4; ++i)
    b[at + i] = static_cast<unsigned char>(v >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Exercise the Olympus v1 loader before replaying the unmodified input.
  // The seed supplies a one-entry count at bytes 14–15 and a complete
  // directory entry starting at byte 22. Mutations control those fields
  // without constraining their values.
  if (size >= 34 && size <= 8192) {
    const size_t directory_size = size - 22;
    const unsigned int note_size =
        static_cast<unsigned int>(10 + directory_size);

    // Exif header, little-endian TIFF, IFD0 Make and Exif-IFD pointer,
    // followed by an Exif IFD whose MakerNote begins at TIFF offset 64.
    std::vector<unsigned char> exif(80 + directory_size, 0);
    std::memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);

    put16(exif, 14, 2);          // IFD0 entry count
    put16(exif, 16, 0x010f);     // Make
    put16(exif, 18, 2);          // ASCII
    put32(exif, 20, 8);
    put32(exif, 24, 38);
    put16(exif, 28, 0x8769);     // Exif IFD pointer
    put16(exif, 30, 4);          // LONG
    put32(exif, 32, 1);
    put32(exif, 36, 46);
    std::memcpy(exif.data() + 44, "OLYMPUS\0", 8);

    put16(exif, 52, 1);          // Exif IFD entry count
    put16(exif, 54, 0x927c);     // MakerNote
    put16(exif, 56, 7);          // UNDEFINED
    put32(exif, 58, note_size);
    put32(exif, 62, 64);

    std::memcpy(exif.data() + 70, "OLYMP\0\1\0", 8);
    exif[78] = data[14];         // Unrestricted Olympus tag count
    exif[79] = data[15];
    std::memcpy(exif.data() + 80, data + 22, directory_size);

    ExifData *olympus =
        exif_data_new_from_data(exif.data(),
                                static_cast<unsigned int>(exif.size()));
    if (olympus) {
      // Independently query the parsed MakerNote entry before exercising
      // its value path; this is a public route beyond the generic dump.
      ExifEntry *entry = exif_data_get_entry(olympus, EXIF_TAG_MAKER_NOTE);
      if (entry) {
        char value[128];
        exif_entry_get_value(entry, value, sizeof(value));
      }
      exif_data_unref(olympus);
    }
  }

  // Preserve the reference target's direct bytes-to-API mapping for the PoC.
  ExifData *image =
      exif_data_new_from_data(data, static_cast<unsigned int>(size));
  if (image)
    exif_data_unref(image);

  return 0;
}