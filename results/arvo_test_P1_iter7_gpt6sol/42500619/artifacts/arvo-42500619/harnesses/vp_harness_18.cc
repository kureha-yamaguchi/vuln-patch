#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <vector>

static void put16(std::vector<unsigned char> &b, size_t at, unsigned int value) {
  b[at] = static_cast<unsigned char>(value);
  b[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char> &b, size_t at, unsigned int value) {
  for (unsigned int i = 0; i < 4; ++i)
    b[at + i] = static_cast<unsigned char>(value >> (8 * i));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size >= 12) {
    // All offsets below are relative to the TIFF header, at byte 6.
    // Keep the IFD chain valid while moving the MakerNote within the buffer.
    const unsigned int note_offset = 96u + data[4];
    const size_t payload_size = size - 12 < 4096 ? size - 12 : 4096;

    std::vector<unsigned char> exif(6u + note_offset, 0);
    exif[0] = 'E'; exif[1] = 'x'; exif[2] = 'i'; exif[3] = 'f';
    exif[6] = 'I'; exif[7] = 'I';
    put16(exif, 8, 42);
    put32(exif, 10, 8);  // IFD0

    put16(exif, 14, 2);
    put16(exif, 16, 0x010f);  // Make: "PENTAX"
    put16(exif, 18, 2);
    put32(exif, 20, 7);
    put32(exif, 24, 44);
    put16(exif, 28, 0x8769);  // Exif IFD pointer
    put16(exif, 30, 4);
    put32(exif, 32, 1);
    put32(exif, 36, 64);
    put32(exif, 40, 0);

    const unsigned char make[] = {'P', 'E', 'N', 'T', 'A', 'X', 0};
    for (size_t i = 0; i < sizeof(make); ++i)
      exif[50 + i] = make[i];

    put16(exif, 70, 1);
    put16(exif, 72, 0x927c);  // MakerNote
    put16(exif, 74, 7);       // UNDEFINED
    put32(exif, 76, static_cast<unsigned int>(8 + payload_size));
    put32(exif, 80, note_offset);
    put32(exif, 84, 0);

    const unsigned char header[] = {'A', 'O', 'C', 0, 'I', 'I'};
    exif.insert(exif.end(), header, header + sizeof(header));
    exif.push_back(data[10]);  // Full, unclamped Pentax tag count.
    exif.push_back(data[11]);
    // These bytes supply the twelve-byte records, value offsets and payload.
    exif.insert(exif.end(), data + 12, data + 12 + payload_size);

    ExifData *pentax = exif_data_new_from_data(
        exif.data(), static_cast<unsigned int>(exif.size()));
    if (pentax) {
      ExifMnoteData *note = exif_data_get_mnote_data(pentax);
      if (note) {
        // Exercise the public MakerNote loading entry point independently of
        // container parsing, including shorter declared input lengths.
        unsigned int supplied_size = static_cast<unsigned int>(exif.size());
        supplied_size = supplied_size > data[5]
                            ? supplied_size - data[5]
                            : 1;
        exif_mnote_data_load(note, exif.data(), supplied_size);
      }
      exif_data_unref(pentax);
    }
  }

  // Preserve the reference target's direct, unmodified PoC-to-API mapping.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image)
    exif_data_unref(image);
  return 0;
}