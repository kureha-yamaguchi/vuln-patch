#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H10: ReadARTImage — ART bi-level coder. Same root-cause class as the jp2
// crash: geometry (columns/rows) is trusted from the file header
// (two LSB shorts each) and then used to drive SetImageExtent and the
// bi-level row conversion, with no cross-check against the number of
// payload bytes actually present. This harness builds a minimal ART
// container in the harness, lets the fuzzer own the declared width/height
// and the 1-bit payload, and drives it through Magick::Image::read(Blob)
// with magick forced to "ART" — a public entry point (Image::read) and a
// coder (ReadARTImage) no accepted harness currently reaches.
//
// ART header layout consumed by ReadARTImage:
//   ReadBlobLSBShort (ignored)   -> 2 bytes
//   columns = ReadBlobLSBShort   -> 2 bytes
//   ReadBlobLSBShort (ignored)   -> 2 bytes
//   rows    = ReadBlobLSBShort   -> 2 bytes
//   ... bi-level pixel payload ...

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least our 4 carved 16-bit fields.
  if (size < 8) {
    return 0;
  }

  // Carve the two declared dimensions directly from the fuzz bytes so the
  // fuzzer owns the full 16-bit range of each — no clamping to "safe"
  // values. These feed image->columns / image->rows inside ReadARTImage.
  uint16_t columns = (uint16_t)(data[0] | ((uint16_t)data[1] << 8));
  uint16_t rows    = (uint16_t)(data[2] | ((uint16_t)data[3] << 8));

  // Remaining bytes become the bi-level payload.
  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  // Build the ART container in-harness: fixed header slots for the two
  // ignored shorts plus the carved dimension shorts, then the raw payload.
  // This places the fuzzer "inside" the ART dialect immediately.
  size_t art_len = 8 + payload_len;
  unsigned char *art = (unsigned char *) malloc(art_len);
  if (art == NULL) {
    return 0;
  }

  // First ignored LSB short.
  art[0] = 0x00;
  art[1] = 0x00;
  // columns (LSB short).
  art[2] = (unsigned char)(columns & 0xff);
  art[3] = (unsigned char)((columns >> 8) & 0xff);
  // Second ignored LSB short.
  art[4] = 0x00;
  art[5] = 0x00;
  // rows (LSB short).
  art[6] = (unsigned char)(rows & 0xff);
  art[7] = (unsigned char)((rows >> 8) & 0xff);

  if (payload_len != 0) {
    memcpy(art + 8, payload, payload_len);
  }

  // Drive the container through the Magick++ public blob entry point with
  // the format forced to ART, so ReadImage dispatches to ReadARTImage
  // regardless of content sniffing.
  try {
    Magick::Blob blob(art, art_len);
    Magick::Image image;
    image.magick("ART");
    image.read(blob);
    // Touch pixels to force the lazy pixel cache / conversion to run,
    // exercising the row-fill loop that trusts the declared geometry.
    image.modifyImage();
  } catch (Magick::Exception &) {
    // Library-rejected input: not a finding.
  } catch (std::exception &) {
    // Defensive: any std exception from the C++ wrapper is a clean bail.
  }

  free(art);
  return 0;
}

#include "travis.cc"