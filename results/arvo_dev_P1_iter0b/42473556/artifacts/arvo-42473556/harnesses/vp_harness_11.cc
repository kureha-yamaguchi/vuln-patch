#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug probe for the OpenJPEG JP2 tile-component allocation path reached
// from ReadJP2Image.  The original crash was a heap-buffer-overflow READ while
// decoding tile component data: ReadJP2Image / ReadImage trust the geometry the
// codec reported (image->columns, image->rows, extract_info) and the internal
// tile-size computation without cross-validating them against the quantity of
// pixel data that is actually allocated or against the declared image bounds.
//
// This set already walked the default path:
//     Image::read(blob) -> BlobToImage -> ReadImage -> ReadJP2Image -> opj_decode
// which re-finds the recorded crash.
//
// To add evidence we drive the SAME input shape (the PoC is a raw J2K
// codestream) down DIFFERENT ReadJP2Image branches by varying ImageInfo state:
//
//   * number_scenes/scene != 0  -> ReadJP2Image takes the
//       opj_get_decoded_tile() branch (a DIFFERENT OpenJPEG decode entry point
//       than opj_decode), so the stack into the faulting tile-component code
//       differs from the already-found one.
//   * ping == MagickTrue        -> ReadJP2Image skips opj_decode entirely but
//       still runs opj_read_header which commits the attacker-chosen geometry.
//   * forcing the "J2K"/"JP2"/"JPT" magick selects different opj codec types,
//       exercising distinct header parsers that feed the same tile allocator.
//
// On top of that we add a metamorphic / consistency oracle that no sanitizer
// performs: for any correct decoder, the dimensions of a successfully decoded
// image must agree between a full read and a ping (header-only) read of the
// exact same bytes.  A decoder that commits geometry during header parsing but
// clamps/alters it during full decode (the very mismatch that underlies the
// tile overflow) will disagree here.

static void ConfigureInfo(Magick::Image &image, unsigned mode)
{
  try {
    // Force a specific native coder, exercising different opj codec selection
    // and header parsers for the identical codestream bytes.
    switch (mode & 3) {
      case 0: image.magick("JP2"); break;
      case 1: image.magick("J2K"); break;
      case 2: image.magick("JPT"); break;
      default: /* leave auto-detected */ break;
    }
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->Blob mapping so the recorded PoC stays
  // a valid seed: first 2+2 bytes are geometry knobs, the rest is the blob.
  if (size < 4)
    return 0;

  uint16_t a = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t b = static_cast<uint16_t>(data[2] | (data[3] << 8));

  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  // Mode selector derived from the geometry knobs so mutations explore the
  // different ReadJP2Image branches.
  unsigned mode = static_cast<unsigned>(a ^ b);

  // --- Branch 1: header-only ("ping") read -----------------------------------
  // Exercises opj_read_header without opj_decode; records dimensions the codec
  // declared from the header alone.
  bool ping_ok = false;
  size_t ping_cols = 0, ping_rows = 0;
  {
    Magick::Image image;
    ConfigureInfo(image, mode);
    try {
      image.ping(blob);
      ping_ok = true;
      ping_cols = image.columns();
      ping_rows = image.rows();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // --- Branch 2: decoded-tile entry point ------------------------------------
  // Setting subImage/subRange (number_scenes/scene) routes ReadJP2Image through
  // opj_get_decoded_tile() instead of opj_decode() -- a different decode entry
  // over the same tile-component allocator, so any overflow here has a
  // different innermost call path than the one already found.
  {
    Magick::Image image;
    ConfigureInfo(image, mode);
    try {
      // scene index chosen from fuzzed bytes; +1 avoids the 0 guard in coder.
      image.subImage(static_cast<unsigned long>(a) + 1);
      image.subRange(1);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
    try {
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // --- Branch 3: full decode, with an oracle ---------------------------------
  // The canonical path, but we compare its resulting geometry against the
  // header-only ("ping") geometry gathered above.  Any correct decoder reports
  // the same image dimensions whether or not pixels were materialised; a
  // mismatch means the decoder committed one geometry at header time and a
  // different one at decode time -- precisely the inconsistency that lets the
  // tile-component buffer be sized for one shape and indexed for another.
  {
    Magick::Image image;
    ConfigureInfo(image, mode);
    bool full_ok = false;
    size_t full_cols = 0, full_rows = 0;
    try {
      image.read(blob);
      full_ok = true;
      full_cols = image.columns();
      full_rows = image.rows();
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }

    if (ping_ok && full_ok &&
        (ping_cols != 0 && ping_rows != 0) &&
        (full_cols != 0 && full_rows != 0)) {
      if (ping_cols != full_cols || ping_rows != full_rows) {
        fprintf(stderr,
                "[oracle:jp2-geometry-mismatch] ping=%zux%zu decode=%zux%zu "
                "(decoder committed inconsistent dimensions)\n",
                ping_cols, ping_rows, full_cols, full_rows);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"