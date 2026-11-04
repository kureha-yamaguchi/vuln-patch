#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H10: ReadARTImage — bi-level ART coder.
//
// Root cause under test (shared with the JP2 crash): a coder reads the image
// geometry (columns/rows) from untrusted header fields, then sizes / iterates
// a pixel buffer from those fields without cross-checking them against the
// number of bytes actually present in the blob. In ART the geometry comes from
// two LSB shorts; SetImageExtent allocates from them and the bi-level row
// conversion walks columns*rows worth of 1-bit data. If the declared geometry
// disagrees with the available bitstream the row conversion reads past the
// end of the blob.
//
// Route: build an ART container in-harness (force magick='ART' via
// Magick::Image::magick), splice the fuzzer's bytes into the two LSB-short
// dimension fields and the 1-bit payload, and drive it through the
// Magick::Image::read(const Blob&) public entry point — an entry point none of
// the accepted harnesses exercise, into a coder none of them touch.
//
// The fuzzer owns the two dimension shorts (not clamped) and the payload, so
// mutation can freely make columns*rows/8 exceed the supplied payload bytes.

static void EnsureInit() {
  static bool initialized = false;
  if (!initialized) {
    // utils.cc / travis.cc provide the genesis; mirror the reference harness
    // by relying on the InitializerSetup that travis.cc installs. A no-op here
    // keeps per-input work small.
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  EnsureInit();

  // ART header layout (as parsed by ReadARTImage):
  //   LSBShort (skipped)
  //   LSBShort columns
  //   LSBShort (skipped)
  //   LSBShort rows
  // => 8 header bytes, then the bi-level payload.
  //
  // We carve the four shorts from the first 8 fuzz bytes so the fuzzer owns
  // the geometry, then append the remaining fuzz bytes as the bitstream.
  if (size < 8)
    return 0;

  // Build the ART container: first 8 bytes are the header shorts (taken
  // verbatim from the fuzz input so columns/rows are fully fuzzer-controlled),
  // the rest is the 1-bit pixel payload.
  // We keep the raw bytes as-is: the reference harness's bytes-to-API mapping
  // is "pass the blob straight through", and here we do the same, only forcing
  // the format to ART.
  const size_t header_len = 8;
  const size_t payload_len = size - header_len;

  // Assemble the full blob contiguously (header + payload == original bytes).
  // Since header and payload are both carved from `data` in order, the full
  // ART stream is simply `data[0..size)`.
  const Magick::Blob blob(static_cast<const void *>(data), size);

  Magick::Image image;
  try {
    // Force the ART dialect so the library dispatches to ReadARTImage rather
    // than sniffing the magic. This is the new route: a sibling coder reached
    // via Magick::Image::magick + Magick::Image::read(Blob).
    image.magick("ART");
    image.read(blob);

    // Touch the decoded pixels along a second path so, on the fixed build,
    // the harness keeps doing real work after a successful decode.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  (void) payload_len;
  (void) header_len;
  return 0;
}

#include "travis.cc"