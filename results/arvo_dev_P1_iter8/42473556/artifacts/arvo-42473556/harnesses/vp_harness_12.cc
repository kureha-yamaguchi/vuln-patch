#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H8: drive BlobToImage -> ReadImage -> ReadAVSImage through the Magick++
// Image::read(const Blob&) public entry (a region function not yet exercised
// by the accepted harness set). The AVS X reader takes two MSB longs
// (width,height) from the start of the blob, then copies width*height pixels
// from the remaining data. If the declared geometry exceeds what the blob can
// supply, the same "trust-the-header-geometry-vs-buffer" overread class as the
// JP2 root cause is reached. We carve the two longs from the fuzz bytes and
// give libFuzzer the FULL range (no clamping) so it can drive the mismatch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least enough bytes to carve the two 32-bit dimension fields plus
  // some payload tail that becomes AVS pixel data.
  if (size < 8)
    return 0;

  // Carve controlling fields: AVS width and height are MSB (big-endian) longs.
  // Take them directly from the fuzz bytes so the fuzzer owns the full 32-bit
  // range of each. We deliberately do NOT clamp to the available payload size:
  // a declared product larger than the blob is exactly the violation we want.
  uint32_t width  = (static_cast<uint32_t>(data[0]) << 24) |
                    (static_cast<uint32_t>(data[1]) << 16) |
                    (static_cast<uint32_t>(data[2]) << 8)  |
                    (static_cast<uint32_t>(data[3]));
  uint32_t height = (static_cast<uint32_t>(data[4]) << 24) |
                    (static_cast<uint32_t>(data[5]) << 16) |
                    (static_cast<uint32_t>(data[6]) << 8)  |
                    (static_cast<uint32_t>(data[7]));

  // Build the AVS container in the harness: 4-byte MSB width, 4-byte MSB
  // height, then the remaining fuzz bytes verbatim as the pixel payload. This
  // starts the fuzzer inside the AVS dialect instead of making it discover the
  // header layout.
  size_t tail = size - 8;
  size_t total = 8 + tail;
  unsigned char *buf = static_cast<unsigned char *>(malloc(total));
  if (buf == nullptr)
    return 0;

  buf[0] = static_cast<unsigned char>((width  >> 24) & 0xFF);
  buf[1] = static_cast<unsigned char>((width  >> 16) & 0xFF);
  buf[2] = static_cast<unsigned char>((width  >> 8)  & 0xFF);
  buf[3] = static_cast<unsigned char>((width)        & 0xFF);
  buf[4] = static_cast<unsigned char>((height >> 24) & 0xFF);
  buf[5] = static_cast<unsigned char>((height >> 16) & 0xFF);
  buf[6] = static_cast<unsigned char>((height >> 8)  & 0xFF);
  buf[7] = static_cast<unsigned char>((height)       & 0xFF);
  if (tail != 0)
    memcpy(buf + 8, data + 8, tail);

  try {
    Magick::Blob blob(buf, total);
    Magick::Image image;
    // Force the AVS coder branch regardless of content sniffing: set the
    // magick/format hint on the image before reading. This routes
    // BlobToImage -> ReadImage -> ReadAVSImage.
    image.magick("AVS");
    image.read(blob);
    // Touch a derived property so a successful decode is actually materialised
    // (exercises the path beyond header parse). Values intentionally unused.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    free(buf);
    return 0;
  } catch (...) {
    free(buf);
    return 0;
  }

  free(buf);
  return 0;
}

#include "travis.cc"