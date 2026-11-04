#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// H7: ReadBGRImage (raw BGR, interlace / partition modes).
// Root-cause family: a coder sizes / indexes pixel storage from geometry that
// comes from one place (ImageInfo size / extract offsets / depth) while the
// actual data comes from another (the blob). For raw BGR the caller owns the
// geometry completely, so we hand libFuzzer the whole range of
// width/height/offset/depth/interlace and let the payload be the raw pixels.
//
// Byte mapping for the anchored read is identical to the reference harness:
//   [0..1] Width (uint16), [2..3] Height (uint16), [4..] blob.
// Extra BGR controls are carved from the tail of the input. These tail bytes
// stay part of the blob, so the anchored mapping is unchanged.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  uint16_t Width;
  uint16_t Height;
  if (Size < (sizeof(Width) + sizeof(Height))) {
    return 0;
  }
  memcpy(&Width, Data, sizeof(Width));
  memcpy(&Height, Data + sizeof(Width), sizeof(Height));
  const uint8_t *payload = Data + sizeof(Width) + sizeof(Height);
  const size_t payload_size = Size - (sizeof(Width) + sizeof(Height));
  if (payload_size == 0) {
    return 0;
  }
  const Magick::Blob blob(payload, payload_size);

  // ---- New route: raw BGR reader with caller-specified geometry ----
  {
    // Tail-carved controls (default to zero if the input is short).
    uint8_t ctl[6] = {0, 0, 0, 0, 0, 0};
    size_t take = payload_size < sizeof(ctl) ? payload_size : sizeof(ctl);
    memcpy(ctl + (sizeof(ctl) - take), payload + (payload_size - take), take);

    const int interlace = ctl[0] % 8;  // Undefined..PNG, includes Partition
    size_t depth = static_cast<size_t>(ctl[1] & 0x3f);
    if (depth == 0)
      depth = 8;
    const ssize_t xoff = static_cast<ssize_t>(static_cast<int8_t>(ctl[2]));
    const ssize_t yoff = static_cast<ssize_t>(static_cast<int8_t>(ctl[3]));
    // Use the same Width/Height as the reference mapping, but keep the
    // pixel cache bounded to keep per-input work small: the geometry relation
    // with the blob length is what matters, not absolute magnitude.
    size_t bw = static_cast<size_t>(Width) % 513;
    size_t bh = static_cast<size_t>(Height) % 513;
    if (bw == 0)
      bw = 1 + (ctl[4] & 0x0f);
    if (bh == 0)
      bh = 1 + (ctl[5] & 0x0f);

    const char *magicks[] = {"BGR", "BGRA", "BGRO"};
    const std::string magick = magicks[ctl[4] % 3];

    try {
      Magick::Image bgr;
      bgr.interlaceType(static_cast<Magick::InterlaceType>(interlace));
      bgr.read(blob, Magick::Geometry(bw, bh, xoff, yoff), depth, magick);
      // Exercise the decoded image a little (crop with fuzz geometry).
      bgr.crop(Magick::Geometry(Width, Height));
    } catch (Magick::Exception &e) {
      // rejected input; fine
    }
  }

  // ---- Anchored route: identical to the reference harness ----
  Magick::Image image;
  try {
    image.read(blob);
    image.crop(Magick::Geometry(Width, Height));
  } catch (Magick::Exception &e) {
    return 0;
  }
  return 0;
}