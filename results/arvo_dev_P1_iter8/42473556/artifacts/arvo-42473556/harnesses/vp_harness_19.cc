#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>
#include "utils.cc"

// H2: ReadJP2Image via Magick::Image::read(Blob) with an extract/crop
// geometry set on the ImageInfo so that image->columns/image->rows != 0 when
// ReadJP2Image runs. That drives execution through the opj_set_decode_area()
// branch before opj_decode(), the extract/crop region path named by the
// hypothesis -- a distinct route into the same unchecked pixel-copy loop.
//
// We keep the reference harness's bytes->API mapping: the first 4 bytes carve
// the crop width/height (so the recorded PoC remains a valid seed), and the
// remainder is handed to Magick::Image::read() verbatim as the J2K blob.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint16_t Width;
  uint16_t Height;
  if (size < (sizeof(Width) + sizeof(Height))) {
    return 0;
  }

  Width = *reinterpret_cast<const uint16_t *>(data);
  Height = *reinterpret_cast<const uint16_t *>(data + sizeof(Width));

  const uint8_t *payload = data + sizeof(Width) + sizeof(Height);
  size_t payload_size = size - (sizeof(Width) + sizeof(Height));

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Set an extract/crop region on the ImageInfo BEFORE reading. In
    // ImageMagick this populates image_info->extract and causes the reader's
    // AcquireImage path to seed image->columns/image->rows and
    // image->extract_info, which makes ReadJP2Image take the
    // opj_set_decode_area() branch -- the sibling route for H2.
    //
    // Give the fuzzer the full uint16 range for the crop geometry (no clamp)
    // so the declared region can disagree with the codestream tile geometry.
    Magick::Geometry region(Width, Height);
    image.size(region);
    image.read(blob);

    // Explore further around the anchored decode: on the fixed build the
    // known crash is gone, so these calls actually run and drive the decoded
    // state through additional routes that the reference harness never takes.
    (void) image.columns();
    (void) image.rows();
    image.crop(region);
  } catch (Magick::Exception &e) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}

#include "travis.cc"