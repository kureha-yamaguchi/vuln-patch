#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>
#include "utils.cc"

// H4: opj_set_decode_area route.
//
// ReadJP2Image calls opj_set_decode_area(jp2_codec, jp2_image, extract.x,
// extract.y, extract.x+columns, extract.y+rows) ONLY when
// image->columns != 0 && image->rows != 0. The reference harness drives the
// JP2 reader through a plain Image::read(blob) where columns/rows are still 0,
// so that branch is never taken. Here we set an extract geometry on the
// ImageInfo via Magick::Image::size()/extract-geometry before reading, so the
// reader populates image->columns/rows/extract_info and takes the
// opj_set_decode_area path. The SIZ dimensions (fuzz-owned) and the extract
// rectangle (fuzz-owned) are both carried straight from the input, so the
// requested decode area can be inconsistent with the trusted SIZ dimensions.
//
// New route relative to the accepted set: a different public entry point
// (Magick::Image::size()/attributes) is used to steer ReadJP2Image down the
// extraction branch, exercising opj_set_decode_area instead of plain opj_decode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve extract geometry fields from the first bytes, remainder is the
  // codestream payload spliced after a fixed SOC magic so the fuzzer starts
  // inside the J2K dialect (IsJ2K -> OPJ_CODEC_J2K).
  //
  // Layout:
  //   [0..1]  extract width  (uint16)
  //   [2..3]  extract height (uint16)
  //   [4..5]  extract x off  (uint16)
  //   [6..7]  extract y off  (uint16)
  //   [8..]   J2K codestream payload (fuzzer-owned, may itself start with SOC)
  const size_t kHdr = 8;
  if (size < kHdr + 4)
    return 0;

  uint16_t ew = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t eh = (uint16_t)(data[2] | (data[3] << 8));
  uint16_t ex = (uint16_t)(data[4] | (data[5] << 8));
  uint16_t ey = (uint16_t)(data[6] | (data[7] << 8));

  const uint8_t *payload = data + kHdr;
  size_t payload_len = size - kHdr;

  // Build the codestream: emit the fixed J2K SOC marker (0xFF4F) up front so
  // the reader's IsJ2K() check selects OPJ_CODEC_J2K regardless of what the
  // first payload bytes mutate to, then splice the fuzz bytes (which hold the
  // SIZ/COD/SOT markers) immediately after. If the payload already begins with
  // the SOC magic we keep it as-is so the recorded PoC remains a valid seed.
  Magick::Blob blob;
  if (payload_len >= 2 && payload[0] == 0xFF && payload[1] == 0x4F) {
    blob.update(payload, payload_len);
  } else {
    unsigned char *buf = (unsigned char *)malloc(payload_len + 2);
    if (buf == nullptr)
      return 0;
    buf[0] = 0xFF;
    buf[1] = 0x4F;
    memcpy(buf + 2, payload, payload_len);
    blob.update(buf, payload_len + 2);
    free(buf);
  }

  Magick::Image image;

  // Drive the EXTRACTION branch of ReadJP2Image: a non-empty size() plus a
  // "page"/extract geometry makes the reader set image->columns/rows and
  // image->extract_info, which forces the opj_set_decode_area call with
  // fuzzer-owned bounds that may disagree with the trusted SIZ dimensions.
  try {
    char geom[64];
    // WxH+X+Y extraction geometry; all four fields fuzzer-owned, unclamped.
    snprintf(geom, sizeof(geom), "%ux%u+%u+%u",
             (unsigned)ew, (unsigned)eh, (unsigned)ex, (unsigned)ey);

    // size() seeds image->columns/rows for coders that honor the requested
    // extent; the extract/page geometry supplies extract_info.x/y.
    image.size(Magick::Geometry((unsigned)ew, (unsigned)eh));
    image.page(Magick::Geometry(geom));

    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"