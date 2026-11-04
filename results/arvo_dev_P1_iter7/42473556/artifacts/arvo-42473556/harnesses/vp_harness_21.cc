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
#include <vector>

// Route H9: drive the AAI Dune coder (ReadAAIImage) through Magick++
// Image::magick("AAI") + Image::read(Blob). The fuzzer owns the LSB
// width/height header longs and the pixel body. The idea under test is
// whether a coder trusts header geometry over the bytes actually present.
// After that, the reference harness's anchored mapping runs unchanged:
// the first 4 bytes are the crop geometry and the rest is the blob for
// generic read.

static uint32_t LoadLE32(const uint8_t *p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

static void StoreLE32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back(static_cast<uint8_t>(x & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  // ---- NEW ROUTE: build an AAI container in the harness. ----
  // ReadAAIImage reads width=ReadBlobLSBLong, height=ReadBlobLSBLong, then
  // iterates width*height pixels. Carve those two controlling fields from
  // the fuzz bytes and give the fuzzer the full range (no clamping), so a
  // declared geometry inconsistent with the available body is tested.
  uint32_t aai_width = LoadLE32(data);
  uint32_t aai_height = LoadLE32(data + 4);

  const uint8_t *body = data + 8;
  size_t body_len = size - 8;

  std::vector<uint8_t> aai;
  aai.reserve(8 + body_len);
  StoreLE32(aai, aai_width);
  StoreLE32(aai, aai_height);
  aai.insert(aai.end(), body, body + body_len);

  try {
    Magick::Blob aai_blob(aai.data(), aai.size());
    Magick::Image aai_image;
    aai_image.magick("AAI");  // force the AAI dialect
    aai_image.read(aai_blob);
  } catch (Magick::Exception &) {
    // library rejected it; fine.
  } catch (...) {
  }

  // ---- ANCHOR: keep the reference harness's bytes-to-API mapping so the
  // recorded JP2 PoC stays a valid seed. First 4 bytes = crop geometry,
  // remainder = blob for a generic detected-format read. ----
  if (size >= 4) {
    uint16_t Width = *reinterpret_cast<const uint16_t *>(data);
    uint16_t Height = *reinterpret_cast<const uint16_t *>(data + 2);
    const Magick::Blob blob(data + 4, size - 4);
    Magick::Image image;
    try {
      image.read(blob);
      image.crop(Magick::Geometry(Width, Height));
    } catch (Magick::Exception &) {
    } catch (...) {
    }
  }

  return 0;
}