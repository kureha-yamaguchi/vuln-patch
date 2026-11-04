#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H8: ReadAVSImage via Magick::Image::read(Blob) with a forced AVS magic.
//
// Route rationale:
//  - Uses the C++ Magick::Image::read(const Blob&) entry point (a region
//    function NOT yet exercised by the accepted set), instead of the
//    MagickWand / BlobToImage C paths the other harnesses use.
//  - Forces the "AVS" dialect via Image::magick("AVS") and Blob so the parser
//    enters ReadAVSImage rather than the JP2/BMP/BGR coders already covered.
//  - The AVS X header is two MSB longs: width then height, followed by
//    width*height*4 pixel bytes. ReadAVSImage trusts width/height from the
//    header and loops over them filling the pixel cache; the same
//    "allocate/iterate from a trusted dimension field without cross-checking
//    the available blob bytes" root cause as the JP2 crash.
//
// We hand libFuzzer full control of the 8 header bytes (width/height) so it
// can drive wildly inconsistent dimensions vs. the actual payload length, and
// splice the remaining fuzz bytes verbatim as the pixel data. We do NOT clamp
// width/height to anything "safe".

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least the 8-byte AVS header (2 x MSB long).
  if (size < 8) {
    return 0;
  }

  // Build an AVS X container in-harness:
  //   bytes 0..3 : width  (MSB long)  -- fuzzer owned
  //   bytes 4..7 : height (MSB long)  -- fuzzer owned
  //   bytes 8..  : pixel payload      -- fuzzer owned (whatever remains)
  //
  // ReadBlobMSBLong reads big-endian. We take the fuzzer's first 8 bytes and
  // emit them unchanged so the dimensions are whatever the fuzzer mutates them
  // into, including values far larger than the available payload.
  //
  // The whole (data, size) is used as the blob body verbatim: the first 8
  // bytes are the header the AVS coder reads, the rest is pixel data. This
  // keeps the bytes-to-API mapping clean (no re-encoding) while placing the
  // controlling width/height fields directly under fuzzer control.

  const Magick::Blob blob(static_cast<const void *>(data), size);

  Magick::Image image;
  try {
    // Force the AVS dialect so SetImageInfo/GetMagickInfo dispatches to
    // ReadAVSImage regardless of blob content.
    image.magick("AVS");
    image.read(blob);

    // Touch decoded geometry so that, on a correct decode, we actually walk
    // the produced pixels. This exercises the region past the header parse.
    const size_t cols = image.columns();
    const size_t rows = image.rows();

    // Oracle: AVS X pixel storage must be at least width*height*4 bytes of
    // declared payload. The header advertises cols*rows pixels; if the coder
    // reported geometry that could not possibly have been backed by the blob
    // body (8-byte header + 4 bytes/pixel), a correct implementation would
    // have rejected it as a truncated/corrupt image rather than returning a
    // decoded image. This catches a fix that merely suppresses the crash
    // symptom while still trusting an over-large dimension field.
    if (cols != 0 && rows != 0) {
      // Available payload bytes beyond the 8-byte header.
      const size_t payload = size - 8;
      // Guard against overflow when multiplying.
      const size_t pixels = cols * rows;
      if (cols != 0 && pixels / cols == rows) {
        const size_t needed = pixels * 4;  // 4 bytes/pixel (RGBA) in AVS X
        if (needed / 4 == pixels && needed > payload) {
          fprintf(stderr,
                  "[oracle:avs-geometry] decoded %zux%zu needs %zu pixel "
                  "bytes but blob only provided %zu\n",
                  cols, rows, needed, payload);
          std::abort();
        }
      }
    }
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}