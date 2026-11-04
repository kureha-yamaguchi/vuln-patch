#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <stdint.h>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& out, size_t at, unsigned int value) {
  out[at] = static_cast<unsigned char>(value);
  out[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char>& out, size_t at, unsigned int value) {
  for (unsigned int i = 0; i < 4; ++i)
    out[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size >= 34 && size <= 4096) {
    // Exif header, TIFF IFD0, Exif IFD, then an AOC/II MakerNote.
    // The PoC supplies a count of one and a complete first tag record
    // at bytes 14-15 and 22-33, respectively. Mutations control those
    // fields without restricting their values.
    std::vector<unsigned char> pentax(86 + (size - 22) + size, 0);
    std::memcpy(pentax.data(), "Exif\0\0II", 8);
    put16(pentax, 8, 42);
    put32(pentax, 10, 8);       // IFD0, relative to the TIFF header

    put16(pentax, 14, 2);       // IFD0 entries
    put16(pentax, 16, 0x010f);  // Make
    put16(pentax, 18, 2);       // ASCII
    put32(pentax, 20, 8);
    put32(pentax, 24, 38);
    std::memcpy(pentax.data() + 44, "PENTAX\0", 8);

    put16(pentax, 28, 0x8769);  // Exif IFD pointer
    put16(pentax, 30, 4);       // LONG
    put32(pentax, 32, 1);
    put32(pentax, 36, 48);

    put16(pentax, 54, 1);       // Exif IFD entries
    put16(pentax, 56, 0x927c);  // MakerNote
    put16(pentax, 58, 7);       // UNDEFINED
    put32(pentax, 60, static_cast<unsigned int>(pentax.size() - 78));
    put32(pentax, 64, 72);      // MakerNote at absolute byte 78

    std::memcpy(pentax.data() + 78, "AOC\0II", 6);
    pentax[84] = data[14];
    pentax[85] = data[15];
    // The first twelve bytes are a tag record. Subsequent bytes can be
    // further records; the full input also serves as referenced payload.
    std::memcpy(pentax.data() + 86, data + 22, size - 22);
    std::memcpy(pentax.data() + 86 + size - 22, data, size);

    ExifData* parsed = exif_data_new_from_data(
        pentax.data(), static_cast<unsigned int>(pentax.size()));
    if (parsed) {
      exif_data_get_mnote_data(parsed);
      exif_data_unref(parsed);
    }

    // Exercise the public load entry point independently on the same
    // constructed Pentax input, before replaying the original PoC.
    ExifData* loaded = exif_data_new();
    if (loaded) {
      exif_data_load_data(
          loaded, pentax.data(), static_cast<unsigned int>(pentax.size()));
      ExifMnoteData* note = exif_data_get_mnote_data(loaded);
      if (note) {
        const int count = exif_mnote_data_count(note);
        for (int i = 0; i < count && i < 4; ++i) {
          char value[128];
          exif_mnote_data_get_value(note, i, value, sizeof(value));
        }
      }
      exif_data_unref(loaded);
    }
  }

  // Preserve the reference target's unmodified bytes-to-API mapping.
  ExifData* original = exif_data_new_from_data(data, size);
  if (original) {
    exif_data_get_mnote_data(original);
    exif_data_unref(original);
  }
  return 0;
}