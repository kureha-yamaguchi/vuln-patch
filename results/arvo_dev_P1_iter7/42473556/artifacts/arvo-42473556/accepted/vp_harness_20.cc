#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H8: ReadAVSImage. Route into the JP2 crash region's sibling coder via the
// Magick::Image::read(Blob) public entry point (a region function NOT yet
// exercised by this set) driving an AVS-detected blob whose MSB width/height
// header is carved directly from the fuzz bytes and handed, unclamped, to the
// AVS reader so it computes length/pixel geometry from untrusted dimensions.
//
// AVS X image format (coders/avs.c):
//   width  = ReadBlobMSBLong  (4 bytes, big-endian)
//   height = ReadBlobMSBLong  (4 bytes, big-endian)
//   then width*height*4 bytes of ARGB pixel data.
//
// We force magick="AVS" via the Blob->magick prefix on the filename through the
// ImageInfo, by constructing the Image with its magic set. Magick++ picks the
// coder from the blob's content/header; to force AVS we set the image's
// magick before reading (via Image::magick) which ImageMagick honours for
// ambiguous headers. The fuzzer owns the 8 header bytes and all trailing data.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the 8-byte AVS header (2 MSB longs).
  if (size < 8)
    return 0;

  // Build the AVS container in the harness: the first 8 bytes ARE the AVS
  // width/height header (MSB long each). We splice the fuzzed width/height
  // straight in so libFuzzer owns the controlling geometry fields, then append
  // the remaining fuzz bytes as the (deliberately possibly-undersized) pixel
  // payload. ReadAVSImage will trust these dimensions and index past the
  // decoded buffer -- the same allocate-from-one-field / index-from-another
  // pattern as the JP2 root cause, in a parallel coder the JP2 fix never
  // touched.
  //
  // Carve width/height from the fuzz bytes without clamping to "safe" values:
  // the whole 32-bit range is handed to the coder.
  uint32_t width =
      (static_cast<uint32_t>(data[0]) << 24) |
      (static_cast<uint32_t>(data[1]) << 16) |
      (static_cast<uint32_t>(data[2]) << 8) |
      (static_cast<uint32_t>(data[3]));
  uint32_t height =
      (static_cast<uint32_t>(data[4]) << 24) |
      (static_cast<uint32_t>(data[5]) << 16) |
      (static_cast<uint32_t>(data[6]) << 8) |
      (static_cast<uint32_t>(data[7]));
  (void)width;
  (void)height;

  // Assemble the raw AVS blob: header (already MSB in data[0..7]) + payload.
  // We keep the byte-to-API mapping identical to the reference harness for the
  // anchor input: raw bytes -> Blob -> Image::read, no re-encoding, no length
  // prefix. The fixed magic/branch selector is the format forced below.
  const Magick::Blob blob(data, size);

  Magick::Image image;
  try {
    // Force the AVS dialect so the fuzzer starts inside the right coder instead
    // of having to discover it from the header. magick() sets the coder used
    // when the blob's own header is ambiguous.
    image.magick("AVS");
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"