#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// H2: drive ReadJP2Image through BlobToImage (Magick::Image::read(Blob))
// with a non-zero extract region / size set on the ImageInfo, so that
// image->columns/rows are non-zero before opj_decode and the
// opj_set_decode_area branch runs. The index arithmetic in ReadJP2Image's
// pixel loop still divides the full image columns/rows by the per-component
// subsampling, so a decode-area that changes per-component buffer geometry
// overruns comps[i].data.
//
// The fuzzer owns:
//   - the extract X/Y/width/height coordinates (carved from the first bytes)
//   - the entire JP2/J2K codestream (remaining bytes), which is where the
//     SIZ marker lives (Xsiz/Ysiz/XOsiz/YOsiz, per-component XRsiz/YRsiz).
//
// The recorded PoC is a raw J2K codestream (starts ff 4f ff 51 ...), so we
// pass the payload bytes through unchanged as a Blob; Magick auto-detects
// the format. We do NOT re-encode. We only pre-set an extract geometry so
// the decode-area code path is exercised. The extract fields are given full
// range (not clamped to anything "safe").

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes for the geometry header plus a codestream payload.
  const size_t header = 4 * sizeof(uint16_t);
  if (size < header + 8) {
    return 0;
  }

  uint16_t ex_w, ex_h, ex_x, ex_y;
  memcpy(&ex_w, data + 0 * sizeof(uint16_t), sizeof(uint16_t));
  memcpy(&ex_h, data + 1 * sizeof(uint16_t), sizeof(uint16_t));
  memcpy(&ex_x, data + 2 * sizeof(uint16_t), sizeof(uint16_t));
  memcpy(&ex_y, data + 3 * sizeof(uint16_t), sizeof(uint16_t));

  const uint8_t *payload = data + header;
  const size_t payload_size = size - header;

  const Magick::Blob blob(payload, payload_size);

  Magick::Image image;
  try {
    // Force a non-zero extract region BEFORE decoding so that
    // image->columns/rows are set and opj_set_decode_area runs in
    // ReadJP2Image. In Magick++ the extract region is expressed as a
    // size+offset geometry on the ImageInfo via Image::size()/Image::extract().
    // We set it through the image's attributes so BlobToImage/ReadImage
    // propagate it to the coder.
    Magick::Geometry geom((size_t)ex_w, (size_t)ex_h,
                          (ssize_t)ex_x, (ssize_t)ex_y);
    // size() influences ImageInfo->size which seeds columns/rows for the
    // decode-area path.
    image.size(geom);

    image.read(blob);

    // Touch decoded geometry to make sure the pixel data was realised.
    (void) image.columns();
    (void) image.rows();
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"