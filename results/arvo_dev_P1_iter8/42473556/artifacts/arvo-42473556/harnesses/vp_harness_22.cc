#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least 8 bytes for the extract-region geometry fields.
  if (size < 8) {
    return 0;
  }

  // Carve the controlling extract-region geometry from the fuzz bytes.
  // These drive image->columns/rows/extract_info.x/.y in ReadJP2Image,
  // which decides whether opj_set_decode_area is invoked (H2 branch).
  uint16_t w = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t h = (uint16_t)(data[2] | (data[3] << 8));
  int16_t x = (int16_t)(data[4] | (data[5] << 8));
  int16_t y = (int16_t)(data[6] | (data[7] << 8));

  const uint8_t *payload = data + 8;
  size_t payload_size = size - 8;
  if (payload_size == 0) {
    return 0;
  }

  // Anchor: the remaining bytes are passed verbatim as the J2K/JP2 blob,
  // matching the reference harness's bytes->Blob mapping so the recorded
  // PoC remains a valid seed.
  const Magick::Blob blob(payload, payload_size);

  // Build the extract geometry. Give the fuzzer the full range of
  // width/height/offset so the declared decode-area geometry can mismatch
  // the codestream's SIZ-derived tile/component dimensions (the H2 root
  // cause). Non-zero columns/rows force the opj_set_decode_area path.
  Magick::Geometry region;
  try {
    region = Magick::Geometry((size_t)w, (size_t)h, (ssize_t)x, (ssize_t)y);
    // Ensure columns/rows non-zero so the extract branch is taken.
    if (region.width() == 0) region.width(1);
    if (region.height() == 0) region.height(1);
    region.aspect(false);
    region.greater(false);
    region.less(false);
  } catch (...) {
    return 0;
  }

  Magick::Image image;
  try {
    // Force JP2/J2K interpretation regardless of detected magick, so the
    // fuzz-controlled J2K codestream reaches ReadJP2Image. The leading
    // magic bytes in the PoC (ff 4f ff 51) make IsJ2K() select OPJ_CODEC_J2K.
    image.magick("J2K");

    // H2 route: read with an extract region. This overload stores the
    // geometry into the ImageInfo so that in ReadJP2Image
    // image->columns/rows != 0, invoking opj_set_decode_area before the
    // sample-copy loop -- the crop/extract variant of the root cause.
    image.read(region, blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  // If the decode succeeded, touch the geometry; harmless but keeps the
  // decoded state live.
  try {
    (void)image.columns();
    (void)image.rows();
  } catch (...) {
    return 0;
  }

  return 0;
}

#include "travis.cc"