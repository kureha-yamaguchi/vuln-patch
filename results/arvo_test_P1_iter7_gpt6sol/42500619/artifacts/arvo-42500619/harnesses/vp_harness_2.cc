#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<unsigned char>& v, size_t at, unsigned int value) {
  v[at] = static_cast<unsigned char>(value);
  v[at + 1] = static_cast<unsigned char>(value >> 8);
}

static void put32(std::vector<unsigned char>& v, size_t at, unsigned int value) {
  put16(v, at, value);
  put16(v, at + 2, value >> 16);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size >= 32) {
    // Parse the Fuji variant first: the original PoC can crash at the
    // unchanged anchor call below before any subsequent call runs.
    const size_t payload_size = std::min(size - 20, size_t{4096});
    const unsigned int note_size = static_cast<unsigned int>(14 + payload_size);
    std::vector<unsigned char> exif(72 + note_size, 0);

    // EXIF header and little-endian TIFF header; IFD0 is at TIFF offset 8.
    static const unsigned char header[] = {'E', 'x', 'i', 'f', 0, 0};
    std::memcpy(exif.data(), header, sizeof(header));
    exif[6] = 'I';
    exif[7] = 'I';
    put16(exif, 8, 42);
    put32(exif, 10, 8);

    // IFD0: camera Make and a pointer to the EXIF IFD.
    put16(exif, 14, 2);
    put16(exif, 16, 0x010f);  // Make
    put16(exif, 18, 2);       // ASCII
    put32(exif, 20, 9);
    put32(exif, 24, 56);
    put16(exif, 28, 0x8769);  // EXIF IFD pointer
    put16(exif, 30, 4);       // LONG
    put32(exif, 32, 1);
    put32(exif, 36, 38);
    std::memcpy(exif.data() + 62, "FUJIFILM", 9);

    // EXIF IFD: MakerNote at TIFF offset 66.
    put16(exif, 44, 1);
    put16(exif, 46, 0x927c);
    put16(exif, 48, 7);  // UNDEFINED
    put32(exif, 50, note_size);
    put32(exif, 54, 66);

    // Fuji identification is fixed. The displacement, tag count, records,
    // and referenced bytes remain controlled by the fuzz input.
    std::memcpy(exif.data() + 72, "FUJIFILM", 8);
    std::memcpy(exif.data() + 80, data + 24, 4);  // Raw IFD displacement.
    std::memcpy(exif.data() + 84, data + 14, 2);  // Raw tag count.
    std::memcpy(exif.data() + 86, data + 20, payload_size);

    ExifData* fuji =
        exif_data_new_from_data(exif.data(),
                                static_cast<unsigned int>(exif.size()));
    if (fuji) exif_data_unref(fuji);
  }

  // Preserve the reference harness's exact bytes-to-API mapping for the PoC.
  ExifData* image = exif_data_new_from_data(data, size);
  if (image) exif_data_unref(image);
  return 0;
}