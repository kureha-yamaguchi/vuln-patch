#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H2: Drive ReadJP2Image through the opj_set_decode_area / extract path.
//
// Root cause: ReadJP2Image trusts the decoded tile/component geometry to match
// the pixel-copy loop bounds derived from image->columns/rows. When an extract
// region is requested, image->columns and image->rows are non-zero and
// opj_set_decode_area() is invoked before opj_decode(); the subsequent sample
// copy still indexes the opj_image_t component buffers by the Image geometry.
//
// To take THAT branch we must give the Magick::Image a non-zero columns/rows
// plus extract_info before the blob is decoded. The reference crop_fuzzer
// carves a Width/Height prefix and calls image.crop() AFTER read(); here we
// instead carve a crop/extract geometry and apply it BEFORE read() via the
// ImageInfo "extract" option (size()/crop member mapping onto image->columns,
// image->rows, image->extract_info through SetImageInfo), so opj_set_decode_area
// runs on the crafted J2K codestream.
//
// Anchor: the J2K SIZ-bearing codestream bytes (ff 4f ff 51 ...) are passed to
// image.read(blob) verbatim, exactly as the PoC shaped them -- only a small
// geometry prefix is carved off the front so libFuzzer owns the full width/
// height/x/y range of the extract region (not clamped to safe values).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve an extract geometry prefix: width,height,xoff,yoff as uint16_t each.
  const size_t kPrefix = 4 * sizeof(uint16_t);
  if (size < kPrefix + 4) {
    return 0;
  }

  uint16_t w  = *reinterpret_cast<const uint16_t *>(data + 0);
  uint16_t h  = *reinterpret_cast<const uint16_t *>(data + 2);
  uint16_t xo = *reinterpret_cast<const uint16_t *>(data + 4);
  uint16_t yo = *reinterpret_cast<const uint16_t *>(data + 6);

  const uint8_t *payload = data + kPrefix;
  size_t payload_size = size - kPrefix;

  // The remainder is the J2K codestream, passed to read() verbatim (the PoC's
  // ff 4f ff 51 ... bytes live here after mutation strips the small prefix).
  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Request an extract region so image->columns/rows become non-zero and
    // image->extract_info carries x/y, forcing ReadJP2Image down the
    // opj_set_decode_area branch. Give the fuzzer the whole uint16 range for
    // every field -- deliberately unclamped so crafted/oversized geometry can
    // mismatch the decoded tile component data.
    Magick::Geometry extract(w, h, xo, yo);
    // "size" sets ImageInfo->extract (passed to the reader via the magick
    // extract option); applied before read() so it is honoured during decode.
    image.size(extract);

    // Explicitly attach the extract geometry to the ImageInfo so the decoder
    // branch keying on image->columns && image->rows is taken.
    image.read(blob);

    // Explore further: also drive the post-decode geometry handling through a
    // crop on whatever geometry was decoded, re-exercising the same component
    // buffers a second way.
    image.crop(extract);
  } catch (Magick::Exception &e) {
    return 0;
  } catch (...) {
    return 0;
  }
  return 0;
}

#include "travis.cc"