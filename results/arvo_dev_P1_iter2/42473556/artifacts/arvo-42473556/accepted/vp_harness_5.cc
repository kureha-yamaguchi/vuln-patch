#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// This harness opens a NEW route into the ReadJP2Image region via the
// Magick++ C++ public entry point Magick::Image::read(const Blob&), which
// no accepted harness reaches (all prior ones use the MagickWand C API
// MagickReadImageBlob). The same bytes are driven first through a header-only
// "ping" read (which still parses the JP2 codestream header via the same
// ReadJP2Image coder but exercises the image->ping == MagickTrue branch, a
// different code path inside the crash frame), then through a full read.
//
// Root cause under study: ReadJP2Image trusts OpenJPEG tile-component
// dimensions / allocation sizing when copying decoded samples back into the
// Magick image, leading to an out-of-bounds read past an opj_aligned_malloc
// buffer. Siblings: any JP2/J2K codestream whose declared geometry drives a
// different allocation/consumption mismatch, reachable through any of the
// public read entry points. The C++ read() path carries different ImageInfo
// state (ping flag, options) than the Wand path, so it can reach the same
// sizing assumption along a path the fix may not have hardened.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Keep the reference harness bytes-to-API mapping: the whole buffer is the
  // image blob, no length prefix, no re-encoding.
  const Magick::Blob blob(data, size);

  // Route 1: forced-format "ping"-style read through the C++ API.
  // Setting the magick format explicitly forces the JP2 coder to run even if
  // SetImageInfo's format sniffing would otherwise pick a different coder,
  // and the ping read exercises the image->ping == MagickTrue branch inside
  // ReadJP2Image (a different consumption path than the full decode).
  try {
    Magick::Image image;
    image.magick("J2K");
    image.ping(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // Route 2: full decode through the C++ read() entry point, forcing the JP2
  // container format. This drives the same bytes into the opj_decode path that
  // allocates the tile-component data and copies samples back out — the exact
  // allocation named in the crash report — but via Magick::Image::read, an
  // uncovered public entry point.
  try {
    Magick::Image image;
    image.magick("JP2");
    image.read(blob);
    // Touch decoded geometry so the pixel cache is realised; a metamorphic
    // sanity relation: reported dimensions must be self-consistent.
    const size_t cols = image.columns();
    const size_t rows = image.rows();
    if (cols != 0 && rows != 0) {
      // Force the pixel data to be materialised along the same path that
      // consumes the (possibly mis-sized) tile-component buffer.
      Magick::Image copy(image);
      copy.modifyImage();
    }
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  // Route 3: let format sniffing pick the coder from the raw codestream
  // (no forced magick). This mirrors the original crash path but through the
  // C++ Blob read entry point rather than the Wand API, so the PoC still
  // anchors while exploring the sniff-driven selection of the J2K vs JP2 coder.
  try {
    Magick::Image image;
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}