#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H1: ReadJP2Image via Magick::Image::read(const Blob&).
//
// Route distinction from the accepted BlobToImage/ReadInlineImage harnesses:
// this harness drives the C++ Magick++ public entry point
// Magick::Image::read(const Blob&) (listed as an uncovered crash-frame), and
// additionally exercises the single-tile / region-extraction OpenJPEG paths
// inside ReadJP2Image by setting the image's magick, scene and size options
// through the Magick++ Image object before the read. Those options steer
// ReadJP2Image into opj_get_decoded_tile / opj_set_decode_area, which reach
// the SAME opj_alloc_tile_component_data buffer under the SAME trusted-SIZ
// assumption as the recorded over-read, but along different OpenJPEG branches.
//
// The input byte->API mapping matches the reference harness: the fuzz bytes
// become the Blob payload verbatim. We emit a fixed SOC+SIZ-marker scaffold
// so the fuzzer starts inside the raw-J2K dialect (IsJ2K true), and splice the
// fuzz bytes into the dimension-bearing SIZ fields and the trailing markers so
// libFuzzer gets the whole range of Xsiz/Ysiz/XTsiz/YTsiz/components.

static void le16(std::vector<unsigned char> &v, uint16_t x) {
  v.push_back((unsigned char)(x >> 8));
  v.push_back((unsigned char)(x & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const bool initialized = []() {
    // Magick++ Image construction triggers CoreGenesis; nothing extra needed.
    return true;
  }();
  (void)initialized;

  if (size < 8)
    return 0;

  // Carve a few controlling knobs from the leading bytes, leaving the full
  // range open (no clamping to "safe" values).
  const uint32_t Xsiz  = (uint32_t)data[0] << 8 | data[1];
  const uint32_t Ysiz  = (uint32_t)data[2] << 8 | data[3];
  const uint32_t XTsiz = (uint32_t)data[4] << 8 | data[5];
  const uint32_t YTsiz = (uint32_t)((data[6] << 8 | data[7]) | 1); // avoid 0
  const uint8_t  nbytes_for_scaffold = data[0] & 0x03;

  // ---- Variant A: fuzzer-owned raw blob (anchors the recorded PoC) ----
  // Pass the bytes through unchanged so the recorded PoC (ff 4f ff 51 ...)
  // stays a valid seed that routes to ReadJP2Image via SetImageInfo.
  {
    const Magick::Blob blob(data, size);
    Magick::Image image;
    try {
      image.magick("J2K");
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // ---- Variant B: harness-built J2K scaffold with fuzzable SIZ dims,
  //      driven through the single-tile / region-extraction code paths ----
  {
    std::vector<unsigned char> cs;
    // SOC
    cs.push_back(0xff); cs.push_back(0x4f);
    // SIZ marker
    cs.push_back(0xff); cs.push_back(0x51);
    // Lsiz (placeholder, patched below): minimal with 1 component => 38 + 3
    const uint16_t ncomp = 1;
    const uint16_t Lsiz = (uint16_t)(38 + 3 * ncomp);
    le16(cs, Lsiz);
    le16(cs, 0);                 // Rsiz capabilities
    // Xsiz, Ysiz (32-bit big-endian) -- fuzz controlled
    cs.push_back((Xsiz >> 24) & 0xff); cs.push_back((Xsiz >> 16) & 0xff);
    cs.push_back((Xsiz >> 8) & 0xff);  cs.push_back(Xsiz & 0xff);
    cs.push_back((Ysiz >> 24) & 0xff); cs.push_back((Ysiz >> 16) & 0xff);
    cs.push_back((Ysiz >> 8) & 0xff);  cs.push_back(Ysiz & 0xff);
    // XOsiz, YOsiz
    for (int i = 0; i < 8; i++) cs.push_back(0);
    // XTsiz, YTsiz -- fuzz controlled
    cs.push_back((XTsiz >> 24) & 0xff); cs.push_back((XTsiz >> 16) & 0xff);
    cs.push_back((XTsiz >> 8) & 0xff);  cs.push_back(XTsiz & 0xff);
    cs.push_back((YTsiz >> 24) & 0xff); cs.push_back((YTsiz >> 16) & 0xff);
    cs.push_back((YTsiz >> 8) & 0xff);  cs.push_back(YTsiz & 0xff);
    // XTOsiz, YTOsiz
    for (int i = 0; i < 8; i++) cs.push_back(0);
    // Csiz (number of components)
    le16(cs, ncomp);
    // Per-component: Ssiz, XRsiz, YRsiz -- fuzz the precision/subsampling.
    cs.push_back(data[1]);               // Ssiz (precision-1 + sign bit)
    cs.push_back((data[2] & 0x0f) | 1);  // XRsiz (avoid 0)
    cs.push_back((data[3] & 0x0f) | 1);  // YRsiz (avoid 0)

    // Append the rest of the fuzz bytes as the remaining codestream
    // (COD / SOT / tile data markers), owned entirely by the fuzzer.
    cs.insert(cs.end(), data, data + size);

    // Optional padding noise so the fuzzer can nudge tile-data length.
    for (uint8_t k = 0; k < nbytes_for_scaffold; k++)
      cs.push_back(data[size - 1 - (k % size)]);

    const Magick::Blob blob(cs.data(), cs.size());
    Magick::Image image;
    try {
      image.magick("J2K");
      // Steer ReadJP2Image into opj_get_decoded_tile (scene selection path):
      // image_info->number_scenes and scene both non-zero.
      image.subImage(1);
      image.subRange(1);
      // Also request a region extraction so opj_set_decode_area runs with
      // bounds derived from columns/rows vs the trusted SIZ dimensions.
      image.size(Magick::Geometry((Xsiz & 0x7f) + 1, (Ysiz & 0x7f) + 1));
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  return 0;
}