#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H2: ReadJP2Image via the opj_set_decode_area path.
//
// ReadJP2Image enters opj_set_decode_area() when image->columns and
// image->rows are both non-zero. That branch recomputes per-tile-component
// geometry from the (possibly malformed) SIZ header before opj_decode runs
// opj_tcd_decode_tile. The reference crop_fuzzer never populates columns/rows
// BEFORE the decode, so the PoC's crash was found on the plain opj_decode
// path; here we force the extract branch so the same unbounded tile-component
// buffer sizing is exercised under opj_set_decode_area.
//
// We reach ReadJP2Image through the public Magick++ API. To make
// image->columns/rows non-zero at read time, we set the ImageInfo "extract"
// geometry (image_info->extract) which ReadImage/OpenBlob propagates into the
// nascent image before the coder runs. The extract offset/size fields are
// carved directly from the fuzz bytes and handed to libFuzzer unclamped, so
// the extract region can itself be inconsistent with the declared geometry.
//
// Byte mapping preserves the PoC: the first 4 bytes are consumed as geometry
// controls (as in the reference harness, which took Width/Height from the
// leading 4 bytes), and the remainder is the raw image blob passed verbatim
// to Image::read() -- no re-encoding, no length prefix.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same leading-4-byte budget as the reference harness so the recorded
  // PoC (which was shaped for that harness) remains a valid seed.
  if (size < 4)
    return 0;

  uint16_t w = *reinterpret_cast<const uint16_t *>(data);
  uint16_t h = *reinterpret_cast<const uint16_t *>(data + 2);

  const uint8_t *payload = data + 4;
  size_t payload_size = size - 4;
  if (payload_size == 0)
    return 0;

  const Magick::Blob blob(payload, payload_size);

  // Derive an extract geometry that may well be inconsistent with the
  // codestream's declared tile/component geometry. We deliberately feed the
  // fuzzer-controlled width/height straight through (not clamped to anything
  // the header says), with a small offset derived from the same bytes, so the
  // opj_set_decode_area recomputation sees arbitrary bounds.
  //
  // Build a geometry string "WxH+X+Y" and set it as the ImageInfo extract
  // option so ReadImage carries columns/rows/extract_info into ReadJP2Image.
  ssize_t ox = static_cast<ssize_t>(data[0]);
  ssize_t oy = static_cast<ssize_t>(data[1]);

  Magick::Image image;
  try {
    // Force the extract branch: non-zero columns/rows at decode time.
    // Magick::Geometry(width, height, xOff, yOff) -> image_info extract.
    Magick::Geometry extract(static_cast<size_t>(w == 0 ? 1 : w),
                             static_cast<size_t>(h == 0 ? 1 : h),
                             ox, oy);
    extract.aspect(false);
    image.crop(extract);          // no-op pre-read, harmless if ignored
    image.extract(extract);       // sets image_info->extract geometry
  } catch (Magick::Exception &) {
    // geometry construction/assignment failed; fall back to plain read
  } catch (...) {
    return 0;
  }

  try {
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (...) {
    return 0;
  }

  return 0;
}