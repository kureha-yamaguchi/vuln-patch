#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H4: opj_set_decode_area route.
//
// ReadJP2Image only calls opj_set_decode_area when image->columns != 0 and
// image->rows != 0; those are seeded from the ImageInfo size geometry
// (image_info->size) and the extract rectangle from image_info->extract.
// The reference harness never sets a size/extract geometry, so it always takes
// the plain opj_decode branch. By setting Image::size() and
// Image::crop/extract geometry on the ImageInfo BEFORE read(), we drive the
// decode through opj_set_decode_area with a fuzzer-controlled region whose
// bounds are independent of the trusted SIZ dimensions in the codestream.
//
// We build a J2K container in the harness: SOC (ff 4f) + SIZ (ff 51) with the
// SIZ dimension fields carved from the fuzz bytes, then splice the remaining
// fuzz bytes as the rest of the codestream so libFuzzer mutations explore the
// marker space. The extract rectangle (x/y/w/h) is also carved from the fuzz
// bytes and given to the ImageInfo geometry, with the full integer range
// (not clamped to the SIZ dimensions), so the allocate-then-read assumption is
// exercised against mismatched region bounds.

static void put32(std::string &s, uint32_t v) {
  s.push_back(static_cast<char>((v >> 24) & 0xff));
  s.push_back(static_cast<char>((v >> 16) & 0xff));
  s.push_back(static_cast<char>((v >> 8) & 0xff));
  s.push_back(static_cast<char>(v & 0xff));
}
static void put16(std::string &s, uint16_t v) {
  s.push_back(static_cast<char>((v >> 8) & 0xff));
  s.push_back(static_cast<char>(v & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need enough bytes to carve the controlling fields.
  // Layout of carved control block:
  //   [0..3]   Xsiz   [4..7]   Ysiz
  //   [8..11]  XTsiz  [12..15] YTsiz
  //   [16..19] extract x  [20..23] extract y
  //   [24..27] region width  [28..31] region height
  //   [32..]   codestream payload tail (SIZ remainder + following markers)
  const size_t kHdr = 32;
  if (size < kHdr + 2)
    return 0;

  auto rd32 = [&](size_t off) -> uint32_t {
    return (uint32_t(data[off]) << 24) | (uint32_t(data[off + 1]) << 16) |
           (uint32_t(data[off + 2]) << 8) | uint32_t(data[off + 3]);
  };

  const uint32_t Xsiz = rd32(0);
  const uint32_t Ysiz = rd32(4);
  const uint32_t XTsiz = rd32(8);
  const uint32_t YTsiz = rd32(12);
  const int32_t ex_x = static_cast<int32_t>(rd32(16));
  const int32_t ex_y = static_cast<int32_t>(rd32(20));
  const uint32_t reg_w = rd32(24);
  const uint32_t reg_h = rd32(28);

  const uint8_t *tail = data + kHdr;
  const size_t tail_len = size - kHdr;

  // Build a raw J2K codestream so IsJ2K() is true and ReadJP2Image picks
  // OPJ_CODEC_J2K (same dialect as the PoC).
  std::string cs;
  // SOC marker.
  put16(cs, 0xFF4F);

  // SIZ marker (0xFF51). Fixed single-component layout; dimensions fuzzer-owned.
  // Lsiz = 38 + 3*Csiz, with Csiz = 1 -> Lsiz = 41.
  put16(cs, 0xFF51);
  put16(cs, 41);        // Lsiz
  put16(cs, 0);         // Rsiz
  put32(cs, Xsiz);      // Xsiz (image width)   -- fuzzer owned
  put32(cs, Ysiz);      // Ysiz (image height)  -- fuzzer owned
  put32(cs, 0);         // XOsiz
  put32(cs, 0);         // YOsiz
  put32(cs, XTsiz);     // XTsiz (tile width)   -- fuzzer owned
  put32(cs, YTsiz);     // YTsiz (tile height)  -- fuzzer owned
  put32(cs, 0);         // XTOsiz
  put32(cs, 0);         // YTOsiz
  put16(cs, 1);         // Csiz (1 component)
  cs.push_back(static_cast<char>(7));   // Ssiz (8-bit unsigned)
  cs.push_back(static_cast<char>(1));   // XRsiz
  cs.push_back(static_cast<char>(1));   // YRsiz

  // Splice the remaining fuzz bytes as the rest of the codestream so that
  // libFuzzer mutations can supply COD/COC/SOT/tile-data markers freely.
  cs.append(reinterpret_cast<const char *>(tail), tail_len);

  static const bool initialized = []() {
    // Magick++ auto-initialises via BlobToImage/read internals; nothing extra
    // required here beyond what the reference harness relies on.
    return true;
  }();
  (void)initialized;

  const Magick::Blob blob(cs.data(), cs.length());

  Magick::Image image;
  try {
    // Set the size geometry so that ReadJP2Image sees columns/rows != 0 and
    // takes the opj_set_decode_area branch. Width/height derived from the
    // fuzzer-controlled region fields (masked to a sane upper bound only to
    // keep Geometry parsing happy, not to make them consistent with SIZ).
    unsigned int gw = static_cast<unsigned int>(reg_w % 65536u);
    unsigned int gh = static_cast<unsigned int>(reg_h % 65536u);
    if (gw == 0) gw = 1;
    if (gh == 0) gh = 1;

    Magick::Geometry sizeGeom(gw, gh);
    // Encode the extract offsets into the geometry so extract_info.x/y are set.
    sizeGeom.xOff(static_cast<ssize_t>(ex_x));
    sizeGeom.yOff(static_cast<ssize_t>(ex_y));
    image.size(sizeGeom);

    // Drive the decode: this reaches BlobToImage -> ReadImage -> ReadJP2Image,
    // and because size is set, ReadJP2Image calls opj_set_decode_area with the
    // fuzzer-owned extract rectangle before opj_decode.
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}