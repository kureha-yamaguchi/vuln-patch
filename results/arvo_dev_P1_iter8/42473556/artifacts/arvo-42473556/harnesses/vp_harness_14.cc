#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H9: Drive ReadAAIImage via the Magick++ Image::read(const Blob&) entry point.
//
// Root-cause probe: AAI's reader does
//     width  = ReadBlobLSBLong(image);
//     height = ReadBlobLSBLong(image);
// then (after only a width==0/height==0 and EOF guard) copies width*height
// pixels out of the blob -- the same "trust the header geometry against the
// available data" assumption as the JP2 tile-component overread. The fuzzer
// owns the 8 header bytes (the two LSB longs) so the declared geometry can be
// made to exceed the supplied pixel stream, exercising the overread class.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the 8-byte AAI header (two LSB longs).
  if (size < 8) {
    return 0;
  }

  // First 8 bytes are the width,height LSB-longs: keep them VERBATIM from the
  // fuzz input so libFuzzer has the whole 32-bit range for each dimension and
  // can drive a mismatch between declared geometry and available pixel data.
  // The remainder is spliced in as the (short) pixel stream.
  std::vector<unsigned char> container;
  container.reserve(size);
  // header: width (4, LSB) + height (4, LSB)
  container.insert(container.end(), data, data + 8);
  // payload: whatever bytes remain become the pixel stream the AAI reader
  // believes is width*height samples large.
  if (size > 8) {
    container.insert(container.end(), data + 8, data + size);
  }

  try {
    Magick::Blob blob(container.data(), container.size());

    Magick::Image image;
    // magick() hint forces the AAI coder regardless of content sniffing,
    // steering ReadImage -> ReadAAIImage.
    image.magick("AAI");
    // Ensure no accidental extract/crop geometry is pre-set.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"