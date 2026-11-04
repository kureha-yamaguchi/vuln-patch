#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Append a big-endian uint32 length-prefixed box: [len(4)][type(4)][payload]
static void AppendBox(std::vector<uint8_t> &out, const char type[4],
                      const uint8_t *payload, size_t payload_len) {
  uint32_t total = (uint32_t)(8 + payload_len);
  out.push_back((uint8_t)((total >> 24) & 0xff));
  out.push_back((uint8_t)((total >> 16) & 0xff));
  out.push_back((uint8_t)((total >> 8) & 0xff));
  out.push_back((uint8_t)(total & 0xff));
  out.push_back((uint8_t)type[0]);
  out.push_back((uint8_t)type[1]);
  out.push_back((uint8_t)type[2]);
  out.push_back((uint8_t)type[3]);
  if (payload_len)
    out.insert(out.end(), payload, payload + payload_len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need some bytes for the inner codestream. The fuzzer owns the codestream;
  // we fix the JP2 outer boxes so the OPJ_CODEC_JP2 branch is chosen.
  if (size < 2)
    return 0;

  // Build a JP2 (ISO box) container around a fuzzer-controlled codestream.
  std::vector<uint8_t> jp2;
  jp2.reserve(size + 128);

  // 1) JP2 signature box: 00 00 00 0C 6A 50 20 20 0D 0A 87 0A
  {
    static const uint8_t sig_payload[4] = {0x0D, 0x0A, 0x87, 0x0A};
    AppendBox(jp2, "jP  ", sig_payload, sizeof(sig_payload));
  }

  // 2) File Type box 'ftyp': brand 'jp2 ', minor version 0, compat 'jp2 '
  {
    static const uint8_t ftyp_payload[] = {
      'j', 'p', '2', ' ',   // major brand
      0x00, 0x00, 0x00, 0x00, // minor version
      'j', 'p', '2', ' '    // compatibility list
    };
    AppendBox(jp2, "ftyp", ftyp_payload, sizeof(ftyp_payload));
  }

  // 3) jp2h header super-box containing an 'ihdr' box. The ihdr fields are
  //    partly fuzzer-controlled so the box-layer-derived dimensions feeding
  //    tcd can disagree with the codestream SIZ (the H3 hypothesis: the JP2
  //    box layer computes still-unchecked dimensions feeding tcd allocation).
  {
    // ihdr payload: height(4) width(4) nc(2) bpc(1) C(1) UnkC(1) IPR(1) = 14
    uint8_t ihdr[14];
    memset(ihdr, 0, sizeof(ihdr));

    // Carve height/width from the first bytes of the fuzz input so libFuzzer
    // can drive them across the full range. Give it 16-bit control each.
    uint16_t h16 = (uint16_t)(data[0] | (data[1] << 8));
    uint16_t w16 = (size >= 4) ? (uint16_t)(data[2] | (data[3] << 8)) : h16;

    // height (big-endian 32)
    ihdr[0] = 0x00; ihdr[1] = 0x00;
    ihdr[2] = (uint8_t)((h16 >> 8) & 0xff);
    ihdr[3] = (uint8_t)(h16 & 0xff);
    // width (big-endian 32)
    ihdr[4] = 0x00; ihdr[5] = 0x00;
    ihdr[6] = (uint8_t)((w16 >> 8) & 0xff);
    ihdr[7] = (uint8_t)(w16 & 0xff);
    // NC (number of components)
    uint8_t nc = (size >= 5) ? (uint8_t)data[4] : 1;
    if (nc == 0) nc = 1;
    ihdr[8] = 0x00; ihdr[9] = nc;
    // BPC (bits per component minus 1), fuzzer-controlled precision
    ihdr[10] = (size >= 6) ? (uint8_t)data[5] : 7;
    // C (compression type) must be 7 for JPEG2000
    ihdr[11] = 7;
    // UnkC
    ihdr[12] = 0;
    // IPR
    ihdr[13] = 0;

    std::vector<uint8_t> jp2h;
    AppendBox(jp2h, "ihdr", ihdr, sizeof(ihdr));
    AppendBox(jp2, "jp2h", jp2h.data(), jp2h.size());
  }

  // 4) jp2c contiguous codestream box: the fuzzer-controlled inner codestream.
  //    This is where SIZ/COD markers live. We splice the whole fuzz payload
  //    (after the carved header bytes) in as the raw codestream, so mutations
  //    directly vary the tile-component dimensions/precision that tcd trusts.
  {
    size_t off = (size >= 6) ? 6 : (size >= 4 ? 4 : 2);
    const uint8_t *cs = data + off;
    size_t cs_len = size - off;

    // If the payload doesn't already start with the SOC marker (ff 4f),
    // prepend a minimal SIZ scaffold so we land inside the J2K parser.
    std::vector<uint8_t> codestream;
    if (cs_len >= 2 && cs[0] == 0xff && cs[1] == 0x4f) {
      codestream.assign(cs, cs + cs_len);
    } else {
      // SOC marker then let the remaining fuzz bytes form the marker segments.
      codestream.push_back(0xff);
      codestream.push_back(0x4f);
      if (cs_len)
        codestream.insert(codestream.end(), cs, cs + cs_len);
    }
    AppendBox(jp2, "jp2c", codestream.data(), codestream.size());
  }

  // Drive the boxed JP2 blob through Magick++ Image::read(const Blob&),
  // a crash-frame entry point not exercised by the accepted set, forcing
  // the OPJ_CODEC_JP2 (boxed) branch inside ReadJP2Image.
  const Magick::Blob blob(jp2.data(), jp2.size());
  Magick::Image image;
  try {
    image.magick("JP2");
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }
  return 0;
}

#include "travis.cc"