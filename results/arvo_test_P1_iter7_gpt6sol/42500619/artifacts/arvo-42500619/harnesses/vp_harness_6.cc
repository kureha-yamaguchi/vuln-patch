#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <vector>

static void put16(std::vector<unsigned char>& out, unsigned int value) {
  out.push_back(static_cast<unsigned char>(value));
  out.push_back(static_cast<unsigned char>(value >> 8));
}

static void put32(std::vector<unsigned char>& out, unsigned int value) {
  for (unsigned int shift = 0; shift < 32; shift += 8)
    out.push_back(static_cast<unsigned char>(value >> shift));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 32 || size > 4096) return 0;

  // Preserve the full 16-bit APP1 length, tag count, and 32-bit value offset.
  const unsigned int segment_length =
      (static_cast<unsigned int>(data[0]) << 8) | data[1];
  const unsigned int note_offset = 44u + data[6];

  size_t trailing = size - 32;
  if (data[3] & 1u && trailing > data[2]) trailing = data[2];
  const unsigned int note_size = static_cast<unsigned int>(28 + trailing);

  std::vector<unsigned char> jpeg;
  jpeg.reserve(6 + 6 + note_offset + note_size);
  jpeg.push_back(0xff);
  jpeg.push_back(0xd8);
  jpeg.push_back(0xff);
  jpeg.push_back(0xe1);
  jpeg.push_back(static_cast<unsigned char>(segment_length >> 8));
  jpeg.push_back(static_cast<unsigned char>(segment_length));

  const unsigned char exif_header[] = {'E', 'x', 'i', 'f', 0, 0};
  jpeg.insert(jpeg.end(), exif_header, exif_header + sizeof(exif_header));

  // TIFF IFD0 -> EXIF IFD -> Apple MakerNote.
  jpeg.push_back('I');
  jpeg.push_back('I');
  put16(jpeg, 42);
  put32(jpeg, 8);

  put16(jpeg, 1);
  put16(jpeg, 0x8769);
  put16(jpeg, 4);
  put32(jpeg, 1);
  put32(jpeg, 26);
  put32(jpeg, 0);

  put16(jpeg, 1);
  put16(jpeg, 0x927c);
  put16(jpeg, 7);
  put32(jpeg, note_size);
  put32(jpeg, note_offset);
  put32(jpeg, 0);

  jpeg.resize(6 + 6 + note_offset, 0);
  const unsigned char apple_header[] = {
      'A', 'p', 'p', 'l', 'e', ' ', 'i', 'O', 'S', 0, 0, 0, 'I', 'I'};
  jpeg.insert(jpeg.end(), apple_header,
              apple_header + sizeof(apple_header));
  jpeg.push_back(data[14]);
  jpeg.push_back(data[15]);
  jpeg.insert(jpeg.end(), data + 20, data + 32);
  jpeg.insert(jpeg.end(), data + 32, data + 32 + trailing);

  ExifMem* mem = exif_mem_new_default();
  if (mem) {
    ExifData* image = exif_data_new_mem(mem);
    exif_mem_unref(mem);
    if (image) {
      // Exercise the JPEG APP1 route before the original crashing input.
      exif_data_load_data(image, jpeg.data(),
                          static_cast<unsigned int>(jpeg.size()));

      // Also reach the constructed MakerNote when this APP1 is rejected.
      if (!exif_data_get_mnote_data(image)) {
        exif_data_load_data(image, jpeg.data() + 6,
                            static_cast<unsigned int>(jpeg.size() - 6));
      }
      exif_data_unref(image);
    }
  }

  // Keep the recorded PoC's bytes-to-API mapping unchanged.
  ExifData* original =
      exif_data_new_from_data(data, static_cast<unsigned int>(size));
  if (original) exif_data_unref(original);
  return 0;
}