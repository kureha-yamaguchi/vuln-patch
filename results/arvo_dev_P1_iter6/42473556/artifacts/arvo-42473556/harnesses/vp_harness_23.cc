#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Helper: append a 4-byte big-endian value.
static void put_be32(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back((uint8_t)(x >> 24));
  v.push_back((uint8_t)(x >> 16));
  v.push_back((uint8_t)(x >> 8));
  v.push_back((uint8_t)(x));
}

// Emit a JP2 box: 4-byte length (incl header) + 4-byte type + payload.
static void put_box(std::vector<uint8_t> &v, const char type[4],
                    const uint8_t *payload, size_t len) {
  put_be32(v, (uint32_t)(8 + len));
  v.push_back((uint8_t)type[0]);
  v.push_back((uint8_t)type[1]);
  v.push_back((uint8_t)type[2]);
  v.push_back((uint8_t)type[3]);
  if (len != 0 && payload != NULL)
    v.insert(v.end(), payload, payload + len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise the library once.
  static bool initialised = false;
  if (!initialised) {
    const char *argv0 = "fuzzer";
    MagickCore::MagickCoreGenesis(argv0, MagickCore::MagickFalse);
    initialised = true;
  }

  // Need some bytes to carve controlling fields + a codestream payload.
  if (size < 8)
    return 0;

  // The remaining fuzz bytes form the inner J2K codestream wrapped in a jp2c
  // box. This is the attacker-controlled region (SIZ/COD/tile headers) that
  // feeds the trusting tile-component allocation in tcd.c.
  const uint8_t *cs = data;
  size_t cs_len = size;

  // Build the JP2 boxed container (H3 dialect: 00 00 00 0C 6A 50 ...).
  std::vector<uint8_t> jp2;
  jp2.reserve(cs_len + 64);

  // JP2 signature box: length 12, type "jP  ", magic 0D0A870A.
  {
    static const uint8_t sig_payload[4] = {0x0D, 0x0A, 0x87, 0x0A};
    put_box(jp2, "jP  ", sig_payload, sizeof(sig_payload));
  }

  // File type box "ftyp": brand "jp2 ", minor version 0, compat "jp2 ".
  {
    std::vector<uint8_t> ftyp;
    const char brand[4] = {'j', 'p', '2', ' '};
    ftyp.insert(ftyp.end(), brand, brand + 4); // brand
    put_be32(ftyp, 0);                          // minor version
    ftyp.insert(ftyp.end(), brand, brand + 4);  // compatibility entry
    put_box(jp2, "ftyp", ftyp.data(), ftyp.size());
  }

  // jp2 header box "jp2h" containing an image header box "ihdr".
  // ihdr fields: height, width, nc(2), bpc(1), C(1), UnkC(1), IPR(1).
  // Carve height/width/bpc from the fuzz bytes so the fuzzer owns the
  // outer-declared dimensions that the box layer feeds into tcd without
  // revalidation against the inner codestream.
  {
    uint32_t ihdr_h =
        ((uint32_t)data[0] << 8) | (uint32_t)data[1]; // carved height
    uint32_t ihdr_w =
        ((uint32_t)data[2] << 8) | (uint32_t)data[3]; // carved width
    uint8_t nc_hi = data[4];
    uint8_t nc_lo = data[5];
    uint8_t bpc = data[6];

    std::vector<uint8_t> ihdr;
    put_be32(ihdr, ihdr_h); // HEIGHT
    put_be32(ihdr, ihdr_w); // WIDTH
    ihdr.push_back(nc_hi);  // NC (hi)
    ihdr.push_back(nc_lo);  // NC (lo)
    ihdr.push_back(bpc);    // BPC
    ihdr.push_back(7);      // C = 7 (jpeg2000 compression)
    ihdr.push_back(0);      // UnkC
    ihdr.push_back(0);      // IPR

    std::vector<uint8_t> jp2h;
    // nested ihdr box inside jp2h
    put_box(jp2h, "ihdr", ihdr.data(), ihdr.size());
    put_box(jp2, "jp2h", jp2h.data(), jp2h.size());
  }

  // Contiguous codestream box "jp2c" wrapping the fuzz-controlled J2K data.
  put_box(jp2, "jp2c", cs, cs_len);

  // NEW ROUTE: drive the container through Magick++ Image::read(const Blob&),
  // the public C++ entry point not exercised by the existing set. We force the
  // JP2 codec branch by setting the magick to "JP2" on the image's ImageInfo.
  try {
    Magick::Blob blob(jp2.data(), jp2.size());
    Magick::Image image;
    // Hint the format so SetImageInfo/GetMagickInfo pick the JP2 coder, which
    // selects opj_create_decompress(OPJ_CODEC_JP2) in ReadJP2Image.
    image.magick("JP2");
    // Also attach the reduce-factor knob through the standard option so the
    // reduce-driven dimension scaling path is reachable and fuzzer-varied.
    {
      // Use low bits of carved byte as a bounded reduce factor hint.
      char rbuf[8];
      snprintf(rbuf, sizeof(rbuf), "%u", (unsigned)(data[7] & 0x07));
      image.defineValue("jp2", "reduce-factor", rbuf);
    }
    image.read(blob);
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}

#include "travis.cc"