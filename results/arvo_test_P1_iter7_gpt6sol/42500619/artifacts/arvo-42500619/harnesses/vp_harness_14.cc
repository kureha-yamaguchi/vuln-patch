#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& b, size_t p, unsigned int v) {
  b[p] = static_cast<unsigned char>(v);
  b[p + 1] = static_cast<unsigned char>(v >> 8);
}

static void put32(std::vector<unsigned char>& b, size_t p, unsigned int v) {
  for (unsigned int i = 0; i < 4; ++i)
    b[p + i] = static_cast<unsigned char>(v >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 32) {
    // Absolute offsets include the six-byte EXIF header; TIFF offsets do not.
    // IFD0 contains Make and an EXIF-IFD pointer. The EXIF IFD contains
    // MakerNote. Its count, records and payload come from the fuzz input.
    const size_t payload_size = (size - 20 < 8192) ? size - 20 : 8192;
    std::vector<unsigned char> exif(80 + payload_size, 0);

    std::memcpy(exif.data(), "Exif\0\0II", 8);
    put16(exif, 8, 42);
    put32(exif, 10, 8);  // IFD0 at TIFF offset 8.

    put16(exif, 14, 2);
    put16(exif, 16, 0x010f);  // Make: "OLYMPUS".
    put16(exif, 18, 2);
    put32(exif, 20, 8);
    put32(exif, 24, 56);
    put16(exif, 28, 0x8769);  // EXIF IFD pointer.
    put16(exif, 30, 4);
    put32(exif, 32, 1);
    put32(exif, 36, 38);
    put32(exif, 40, 0);

    put16(exif, 44, 1);
    put16(exif, 46, 0x927c);  // MakerNote.
    put16(exif, 48, 7);       // UNDEFINED.
    put32(exif, 50, static_cast<unsigned int>(10 + payload_size));
    put32(exif, 54, 64);
    put32(exif, 58, 0);

    std::memcpy(exif.data() + 62, "OLYMPUS\0", 8);
    std::memcpy(exif.data() + 70, "OLYMP\0\1\0", 8);
    exif[78] = data[14];  // Unrestricted Olympus v1 tag count.
    exif[79] = data[15];
    std::memcpy(exif.data() + 80, data + 20, payload_size);

    ExifData *olympus =
        exif_data_new_from_data(exif.data(),
                                static_cast<unsigned int>(exif.size()));
    if (olympus) {
      ExifMnoteData *note = exif_data_get_mnote_data(olympus);
      if (note) {
        // Exercise the public MakerNote loader independently of EXIF parsing.
        // Shortening its supplied length leaves the allocation intact while
        // testing directory and value bounds against a different end point.
        const size_t removed =
            payload_size < data[19] ? payload_size : data[19];
        exif_mnote_data_set_offset(note, 64);
        exif_mnote_data_load(
            note, exif.data(),
            static_cast<unsigned int>(exif.size() - removed));
      }
      exif_data_unref(olympus);
    }
  }

  // Preserve the reference target's exact bytes-to-API mapping for the PoC.
  ExifData *original = exif_data_new_from_data(data, size);
  if (original)
    exif_data_unref(original);
  return 0;
}