#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H8: ReadAVSImage via BlobToImage('AVS:') -> ReadImage -> ReadAVSImage.
//
// Root cause under test: a format reader trusts header-declared geometry
// (width*height) and iterates a pixel-copy loop over that product without
// bounding it to the actual blob length, causing a heap overread. In the AVS
// X reader the two MSB longs at the head of the stream are width and height;
// the reader rejects only 0 and EOF, not the case where width*height greatly
// exceeds the bytes actually present.
//
// We build the AVS container in the harness: two MSB-ordered 32-bit longs
// (width, height) carved directly from the fuzz bytes, then a short pixel
// payload taken from the remainder. We force the 'AVS' magick via
// Magick::Image::magick() so SetImageInfo takes the AVS reader branch (AVS
// has no distinctive leading magic). The fuzzer owns the two longs across
// their full range.
//
// Route novelty vs the accepted set: this reaches ReadAVSImage (a region
// sibling never exercised) through the Magick++ Image::read(Blob) entry with
// an explicit magick() override — a public entry / mode no accepted harness
// uses — instead of the JP2 reader.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the two 32-bit header fields we control.
  if (size < 8) {
    return 0;
  }

  // Carve width/height from the first 8 bytes; emit them big-endian (MSB long)
  // exactly as ReadBlobMSBLong expects. Give the fuzzer the whole range: do
  // not clamp to "safe" values.
  const uint32_t width =
      (static_cast<uint32_t>(data[0]) << 24) |
      (static_cast<uint32_t>(data[1]) << 16) |
      (static_cast<uint32_t>(data[2]) << 8) |
      (static_cast<uint32_t>(data[3]));
  const uint32_t height =
      (static_cast<uint32_t>(data[4]) << 24) |
      (static_cast<uint32_t>(data[5]) << 16) |
      (static_cast<uint32_t>(data[6]) << 8) |
      (static_cast<uint32_t>(data[7]));

  const uint8_t *payload = data + 8;
  const size_t payload_size = size - 8;

  // Assemble the AVS stream: 8-byte MSB header + payload.
  const size_t stream_size = 8 + payload_size;
  unsigned char *stream = static_cast<unsigned char *>(malloc(stream_size));
  if (stream == nullptr) {
    return 0;
  }

  stream[0] = static_cast<unsigned char>((width >> 24) & 0xFF);
  stream[1] = static_cast<unsigned char>((width >> 16) & 0xFF);
  stream[2] = static_cast<unsigned char>((width >> 8) & 0xFF);
  stream[3] = static_cast<unsigned char>(width & 0xFF);
  stream[4] = static_cast<unsigned char>((height >> 24) & 0xFF);
  stream[5] = static_cast<unsigned char>((height >> 16) & 0xFF);
  stream[6] = static_cast<unsigned char>((height >> 8) & 0xFF);
  stream[7] = static_cast<unsigned char>(height & 0xFF);
  if (payload_size != 0) {
    memcpy(stream + 8, payload, payload_size);
  }

  try {
    const Magick::Blob blob(static_cast<const void *>(stream), stream_size);
    Magick::Image image;
    // Force the AVS reader branch; AVS has no reliable leading magic.
    image.magick("AVS");
    image.read(blob);
  } catch (...) {
    free(stream);
    return 0;
  }

  free(stream);
  return 0;
}