#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& out, size_t at, uint16_t value) {
  out[at] = static_cast<unsigned char>(value);
  out[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char>& out, size_t at, uint32_t value) {
  for (unsigned i = 0; i < 4; ++i)
    out[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

static void inspect_maker_note(ExifContent *content, void *) {
  ExifEntry *entry = exif_content_get_entry(content, EXIF_TAG_MAKER_NOTE);
  if (entry) {
    char value[64];
    exif_entry_get_value(entry, value, sizeof(value));
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 32) {
    // The PoC supplies displacement 12 at bytes 24..27 and tag count 1
    // at bytes 14..15. Both fields remain entirely controlled by the input.
    const size_t tail = size - 32 < 1024 ? size - 32 : 1024;
    const size_t note_size = 26 + tail;
    std::vector<unsigned char> exif(72 + note_size, 0);

    std::memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);                 // IFD0, relative to the TIFF header.

    put16(exif, 14, 2);
    put16(exif, 16, 0x010f);            // Make
    put16(exif, 18, 2);                 // ASCII
    put32(exif, 20, 9);
    put32(exif, 24, 38);                // "FUJIFILM\0" at absolute byte 44.
    put16(exif, 28, 0x8769);            // EXIF IFD pointer
    put16(exif, 30, 4);                 // LONG
    put32(exif, 32, 1);
    put32(exif, 36, 48);                // EXIF IFD at absolute byte 54.
    std::memcpy(exif.data() + 44, "FUJIFILM", 9);

    put16(exif, 54, 1);
    put16(exif, 56, 0x927c);            // MakerNote
    put16(exif, 58, 7);                 // UNDEFINED
    put32(exif, 60, static_cast<uint32_t>(note_size));
    put32(exif, 64, 66);                // MakerNote at absolute byte 72.

    unsigned char *note = exif.data() + 72;
    std::memcpy(note, "FUJIFILM", 8);
    std::memcpy(note + 8, data + 24, 4);   // Fuzz the IFD displacement.
    std::memcpy(note + 12, data + 14, 2); // Fuzz the tag count.
    std::memcpy(note + 14, data + 16, 2); // First tag.
    std::memcpy(note + 16, data + 22, 2); // Format.
    std::memcpy(note + 18, data + 24, 4); // Component count.
    std::memcpy(note + 22, data + 28, 4); // Referenced value offset.
    if (tail)
      std::memcpy(note + 26, data + 32, tail); // Further records and values.

    // Exercise the Fuji loader and inspect the MakerNote in the parsed IFD
    // before the original PoC can crash the anchored Apple call.
    ExifData *fuji = exif_data_new_from_data(
        exif.data(), static_cast<unsigned int>(exif.size()));
    if (fuji) {
      exif_data_foreach_content(fuji, inspect_maker_note, nullptr);
      ExifMnoteData *mn = exif_data_get_mnote_data(fuji);
      if (mn)
        exif_mnote_data_count(mn);
      exif_data_unref(fuji);
    }
  }

  // Preserve the reference harness's unmodified bytes-to-API mapping.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image)
    exif_data_unref(image);
  return 0;
}