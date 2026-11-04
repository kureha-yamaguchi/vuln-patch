#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H9: ReadAAIImage — AAI Dune image coder.
// Root cause mirrored: ReadAAIImage reads LSB width/height longs from the file
// header and iterates over width*height filling pixels, trusting those counts
// against the available bitstream (same "allocate/index from a trusted file
// dimension" assumption as the JP2 comps[i].data index arithmetic).
//
// New route: this harness forces magick='AAI' and drives Image::read(Blob)
// (a region entry point not exercised by the accepted set) into ReadAAIImage,
// instead of the JP2 coder. The fuzzer owns the LSB width/height longs and the
// pixel body so it can drive geometry/payload mismatches directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // We construct an AAI container:
  //   width  : 4 bytes LSB long  (fuzzer-controlled)
  //   height : 4 bytes LSB long  (fuzzer-controlled)
  //   pixel body : remaining fuzz bytes (fuzzer-controlled)
  //
  // The coder is selected explicitly via magick='AAI' on the Blob read, so the
  // fuzzer starts inside the AAI dialect rather than having to discover it.

  if (size < 8) {
    return 0;
  }

  // Carve the controlling width/height from the first 8 bytes verbatim; give
  // libFuzzer the whole range (no clamping to "safe" values).
  const uint8_t *body = data + 8;
  const size_t body_len = size - 8;

  // Build the AAI blob: 8 header bytes (width,height LSB) + body.
  // We pass the fuzz bytes straight through, same bytes-to-API mapping as the
  // reference harness (raw buffer handed to Image::read via Magick::Blob).
  const size_t blob_len = size;

  try {
    Magick::Blob blob(data, blob_len);
    Magick::Image image;
    // Force the AAI coder: set the format magick before reading.
    image.magick("AAI");
    image.fileName("aai:");
    image.read(blob);

    // If the read succeeded, touch the geometry to exercise the decoded buffer.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  // Silence unused warnings in case the body is not separately referenced.
  (void) body;
  (void) body_len;
  return 0;
}

#include "travis.cc"