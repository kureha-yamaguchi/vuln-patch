#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

// H2: drive ReadJP2Image into the opj_get_decoded_tile() branch
// (image_info->number_scenes != 0 && image_info->scene != 0) with a raw J2K
// codestream whose SIZ/COD/QCD/SOT fields are carved from the fuzz input.

namespace {

struct Reader {
  const uint8_t *p;
  size_t n;
  uint8_t u8() {
    if (n == 0) return 0;
    uint8_t v = *p;
    ++p;
    --n;
    return v;
  }
  uint16_t u16() {
    uint16_t hi = u8();
    uint16_t lo = u8();
    return (uint16_t)((hi << 8) | lo);
  }
};

inline void put8(std::vector<uint8_t> &v, uint8_t b) { v.push_back(b); }
inline void put16(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x & 0xff));
}
inline void put32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back((uint8_t)(x >> 24));
  v.push_back((uint8_t)(x >> 16));
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x & 0xff));
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Header carve region: fixed number of control bytes, rest is tile data.
  const size_t kHeader = 48;
  if (Size < kHeader) return 0;

  Reader r{Data, kHeader};

  // ---- scene / tile selection (the H2 branch) ----
  uint16_t scene_raw = r.u16();          // scene = raw+1 -> tile index raw
  uint8_t subrange_raw = r.u8();         // number_scenes, forced non-zero
  uint8_t flags = r.u8();
  uint8_t reduce = r.u8();
  uint8_t layers_opt = r.u8();

  // ---- SIZ ----
  uint16_t rsiz = r.u16();
  uint16_t xsiz = r.u16();
  uint16_t ysiz = r.u16();
  uint16_t xosiz = r.u16();
  uint16_t yosiz = r.u16();
  uint16_t xtsiz = r.u16();
  uint16_t ytsiz = r.u16();
  uint16_t xtosiz = r.u16();
  uint16_t ytosiz = r.u16();
  uint8_t csiz_raw = r.u8();
  uint16_t csiz = (uint16_t)(1 + (csiz_raw % 4));
  uint8_t comp_ssiz[4], comp_dx[4], comp_dy[4];
  for (int i = 0; i < 4; ++i) {
    comp_ssiz[i] = r.u8();
    comp_dx[i] = r.u8();
    comp_dy[i] = r.u8();
  }

  // ---- COD ----
  uint8_t scod = r.u8();
  uint8_t prog = r.u8();
  uint16_t nlayers = r.u16();
  uint8_t mct = r.u8();
  uint8_t levels_raw = r.u8();
  uint8_t cbw = r.u8();
  uint8_t cbh = r.u8();
  uint8_t cbstyle = r.u8();
  uint8_t transform = r.u8();

  // ---- QCD / SOT ----
  uint8_t sqcd = r.u8();
  uint8_t tpsot = r.u8();

  const uint8_t *payload = Data + kHeader;
  size_t payload_len = Size - kHeader;
  // Isot: tile index in SOT is taken from the first two payload bytes if
  // present, otherwise matches the requested scene.
  uint16_t isot = (uint16_t)scene_raw;
  if (payload_len >= 2 && (flags & 0x10)) {
    isot = (uint16_t)((payload[0] << 8) | payload[1]);
    payload += 2;
    payload_len -= 2;
  }
  uint8_t tnsot = (uint8_t)(flags >> 5);

  // Keep the levels within what the QCD length field can describe; the
  // decoder itself validates the upper bound so we allow 0..40.
  uint8_t levels = (uint8_t)(levels_raw % 41);

  std::vector<uint8_t> cs;
  cs.reserve(256 + payload_len);

  // SOC
  put16(cs, 0xFF4F);
  // SIZ
  put16(cs, 0xFF51);
  put16(cs, (uint16_t)(38 + 3 * csiz));
  put16(cs, rsiz);
  put32(cs, xsiz);
  put32(cs, ysiz);
  put32(cs, xosiz);
  put32(cs, yosiz);
  put32(cs, xtsiz);
  put32(cs, ytsiz);
  put32(cs, xtosiz);
  put32(cs, ytosiz);
  put16(cs, csiz);
  for (uint16_t i = 0; i < csiz; ++i) {
    put8(cs, comp_ssiz[i]);
    put8(cs, comp_dx[i]);
    put8(cs, comp_dy[i]);
  }
  // COD
  put16(cs, 0xFF52);
  put16(cs, 12);
  put8(cs, scod & 0x07);
  put8(cs, prog);
  put16(cs, nlayers);
  put8(cs, mct);
  put8(cs, levels);
  put8(cs, cbw);
  put8(cs, cbh);
  put8(cs, cbstyle);
  put8(cs, transform);
  // QCD
  {
    uint8_t style = sqcd & 0x1f;
    size_t nbands = 3u * levels + 1u;
    size_t body;
    if (style == 0)
      body = nbands;           // no quantisation: 1 byte per band
    else if (style == 1)
      body = 2;                // scalar derived: one 2-byte value
    else
      body = 2 * nbands;       // scalar expounded
    put16(cs, 0xFF5C);
    put16(cs, (uint16_t)(3 + body));
    put8(cs, sqcd);
    for (size_t i = 0; i < body; ++i)
      put8(cs, (uint8_t)(0x40 + (i & 0x1f)));
  }
  // SOT
  {
    uint32_t psot = 0;
    if (flags & 0x01)
      psot = (uint32_t)(12 + 2 + payload_len);
    put16(cs, 0xFF90);
    put16(cs, 10);
    put16(cs, isot);
    put32(cs, psot);
    put8(cs, tpsot);
    put8(cs, tnsot);
  }
  // SOD + tile data
  put16(cs, 0xFF93);
  cs.insert(cs.end(), payload, payload + payload_len);
  // EOC
  if (!(flags & 0x02)) put16(cs, 0xFFD9);

  const Magick::Blob blob(cs.data(), cs.size());
  Magick::Image image;
  try {
    // scene != 0 and number_scenes != 0 -> opj_get_decoded_tile branch.
    image.subImage((size_t)scene_raw + 1);
    image.subRange((size_t)(subrange_raw == 0 ? 1 : subrange_raw));
    if (flags & 0x04)
      image.defineValue("jp2", "reduce-factor",
                        std::to_string((int)(int8_t)reduce));
    if (flags & 0x08)
      image.defineValue("jp2", "quality-layers",
                        std::to_string((int)layers_opt));
    image.read(blob);
  } catch (Magick::Exception &e) {
    return 0;
  }
  return 0;
}