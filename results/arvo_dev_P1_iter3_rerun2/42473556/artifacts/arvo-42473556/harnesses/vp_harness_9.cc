#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3: Drive the JP2 decode through the opj_set_decode_area / extract branch of
// ReadJP2Image. That branch runs when image->columns and image->rows are
// non-zero, deriving the decode region from image->extract_info. We populate
// those fields from the fuzz input via the Magick++ ImageInfo-facing setters
// (size(), the "extract" define, subImage()/subRange(), and the jp2 options),
// taking the controlling geometry fields straight from the fuzz bytes without
// clamping, then reading the same J2K codestream the PoC carries.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve controlling fields: width/height (-> columns/rows via size()),
  // x/y offsets (-> extract_info), a scene index and a reduce factor.
  // Layout: [w:u16][h:u16][x:u16][y:u16][scene:u8][reduce:u8] then codestream.
  const size_t kHeader = 2 + 2 + 2 + 2 + 1 + 1;
  if (size < kHeader + 1)
    return 0;

  uint16_t w = static_cast<uint16_t>(data[0] | (data[1] << 8));
  uint16_t h = static_cast<uint16_t>(data[2] | (data[3] << 8));
  int xoff = static_cast<int16_t>(data[4] | (data[5] << 8));
  int yoff = static_cast<int16_t>(data[6] | (data[7] << 8));
  unsigned scene = data[8];
  unsigned reduce = data[9] & 0x1f;

  const uint8_t *payload = data + kHeader;
  size_t payload_len = size - kHeader;

  const Magick::Blob blob(payload, payload_len);

  Magick::Image image;
  try {
    // Build an extract geometry string "WxH+X+Y". When this is applied as the
    // image_info extract option, SetImageInfo populates image->extract_info and
    // ReadJP2Image takes the opj_set_decode_area branch with region-of-interest
    // geometry that may be inconsistent with the header-declared tile buffer.
    char geom[128];
    std::snprintf(geom, sizeof(geom), "%ux%u%+d%+d",
                  static_cast<unsigned>(w), static_cast<unsigned>(h),
                  xoff, yoff);

    // Route the controlling fields into the ImageInfo via public setters.
    // "extract" define flows to ImageInfo->extract (and thence extract_info).
    image.defineValue("jp2", "extract", std::string(geom));
    image.defineSet("jp2", "extract", true);

    // Set the requested decode region size directly; size() writes the
    // ImageInfo->size geometry so columns/rows become non-zero.
    try {
      image.size(Magick::Geometry(geom));
    } catch (Magick::Exception &) {
    }

    // Drive the jp2 option paths the root cause names (cp_reduce / cp_layer):
    // these are read in ReadJP2Image via GetImageOption.
    {
      char rbuf[32];
      std::snprintf(rbuf, sizeof(rbuf), "%u", reduce);
      image.defineValue("jp2", "reduce-factor", std::string(rbuf));
      char qbuf[32];
      std::snprintf(qbuf, sizeof(qbuf), "%u", (scene & 0x0f) + 1u);
      image.defineValue("jp2", "quality-layers", std::string(qbuf));
    }

    // Also request a specific scene so, if the extract branch is not taken,
    // the opj_get_decoded_tile scene branch may run instead — a distinct path.
    try {
      image.subImage(scene);
      image.subRange(1);
    } catch (Magick::Exception &) {
    }

    // Anchor: read the same codestream the PoC carries, now with extract /
    // option state established, so the decode-area path is exercised.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"