#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// H6: drive the JP2/J2K decoder through ReadImage with image->columns/rows
// (and extract offsets) populated from ImageInfo size/extract, so that
// ReadJP2Image takes the opj_set_decode_area branch before decoding.
// The bytes-to-API mapping is the same as crop_fuzzer: two uint16 values
// (width, height) followed by the blob.

static void ReadWithExtract(const Magick::Blob &blob, uint16_t w, uint16_t h,
                            int16_t x, int16_t y, bool use_size) {
  try {
    Magick::Image image;
    MagickCore::ImageInfo *info = image.imageInfo();
    if (info != (MagickCore::ImageInfo *) NULL) {
      char geom[128];
      snprintf(geom, sizeof(geom), "%ux%u%+d%+d", (unsigned) w, (unsigned) h,
               (int) x, (int) y);
      (void) MagickCore::CloneString(&info->extract, geom);
    }
    if (use_size)
      image.read(blob, Magick::Geometry(w, h));
    else
      image.read(blob);
    // Exercise the decoded (partial) result a bit.
    if (image.columns() != 0 && image.rows() != 0)
      image.crop(Magick::Geometry(w ? w : 1, h ? h : 1));
  } catch (Magick::Exception &e) {
  } catch (...) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  uint16_t Width;
  uint16_t Height;
  if (Size < (sizeof(Width) + sizeof(Height))) {
    return 0;
  }
  memcpy(&Width, Data, sizeof(Width));
  memcpy(&Height, Data + sizeof(Width), sizeof(Height));
  const uint8_t *payload = Data + sizeof(Width) + sizeof(Height);
  size_t payload_size = Size - (sizeof(Width) + sizeof(Height));
  if (payload_size == 0)
    return 0;

  // Extract offsets taken from the tail of the input (without altering the
  // payload passed to the decoder).
  int16_t ox = 0, oy = 0;
  if (payload_size >= 4) {
    uint16_t ux, uy;
    memcpy(&ux, payload + payload_size - 4, 2);
    memcpy(&uy, payload + payload_size - 2, 2);
    ox = (int16_t) ux;
    oy = (int16_t) uy;
  }

  const Magick::Blob blob(payload, payload_size);

  // Route 1: size option only -> columns/rows set, extract x/y = 0.
  ReadWithExtract(blob, Width, Height, 0, 0, true);

  // Route 2: extract geometry with fuzzer-controlled (possibly negative)
  // offsets -> opj_set_decode_area with arbitrary window.
  ReadWithExtract(blob, Width, Height, ox, oy, false);

  // Anchor: same mapping as the reference crop harness.
  Magick::Image image;
  try {
    image.read(blob);
    image.crop(Magick::Geometry(Width, Height));
  } catch (Magick::Exception &e) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}