#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// H3: Drive the JP2/J2K tile-component over-read through the JP2 *box container*
// path (OPJ_CODEC_JP2) instead of the raw J2K codestream path. The crash lives
// in ReadJP2Image -> opj_read_header/opj_decode -> opj_tcd_decode_tile, which
// allocates tile-component data from the trusted SIZ/COD/tile dimensions and
// then over-reads it. The container the reader selects (IsJ2K true -> J2K,
// else JP2) decides which outer branch and codec reaches that same allocation.
//
// We wrap the fuzz-controlled codestream (the same SIZ/COD/SOT marker soup the
// PoC carries) inside a minimal but valid JP2 box structure so that IsJ2K()
// returns false and ReadJP2Image takes the OPJ_CODEC_JP2 branch. The fuzz bytes
// become the jp2c (contiguous codestream) box payload verbatim -- no length
// prefix, no re-encoding -- so the recorded PoC seed still drives the inner
// decoder along this alternate container route.

namespace {

// Append a 32-bit big-endian value.
static void put_u32(std::string &b, uint32_t v) {
  b.push_back(static_cast<char>((v >> 24) & 0xff));
  b.push_back(static_cast<char>((v >> 16) & 0xff));
  b.push_back(static_cast<char>((v >> 8) & 0xff));
  b.push_back(static_cast<char>(v & 0xff));
}

static void put_u16(std::string &b, uint16_t v) {
  b.push_back(static_cast<char>((v >> 8) & 0xff));
  b.push_back(static_cast<char>(v & 0xff));
}

// Emit a JP2 box: [length:4][type:4][payload].
static void put_box(std::string &b, const char type[4], const std::string &payload) {
  put_u32(b, static_cast<uint32_t>(8 + payload.size()));
  b.append(type, 4);
  b.append(payload);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // The whole fuzz input is treated as the raw codestream that goes inside the
  // jp2c box. This keeps the reference harness's bytes-to-API mapping: the PoC
  // seed's SIZ/COD/SOT markers flow unchanged into the decoder, just through a
  // JP2 container this time.
  std::string container;

  // ---- JP2 signature box: "jP  " with 0x0D0A870A ----
  {
    std::string sig;
    put_u32(sig, 0x0D0A870A);
    put_box(container, "jP  ", sig);
  }

  // ---- ftyp box: brand "jp2 ", minor version 0, compat list "jp2 " ----
  {
    std::string ftyp;
    ftyp.append("jp2 ", 4);  // major brand
    put_u32(ftyp, 0);        // minor version
    ftyp.append("jp2 ", 4);  // compatible brand
    put_box(container, "ftyp", ftyp);
  }

  // ---- jp2h header box containing an ihdr box ----
  // ihdr: height(4) width(4) nc(2) bpc(1) C(1) UnkC(1) IPR(1)
  // We let a few leading fuzz bytes steer the declared container dimensions so
  // that the JP2-box ihdr dimensions can disagree with the inner SIZ marker --
  // exactly the "trusted dimensions vs actual buffer" mismatch at root cause.
  {
    std::string ihdr;
    uint32_t h = 1, w = 1;
    uint16_t nc = 1;
    uint8_t bpc = 7;  // 8-bit, unsigned

    if (size >= 2) w = static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8);
    if (size >= 4) h = static_cast<uint32_t>(data[2]) | (static_cast<uint32_t>(data[3]) << 8);
    if (size >= 5) nc = static_cast<uint16_t>(data[4] & 0x0f);
    if (size >= 6) bpc = data[5];
    if (nc == 0) nc = 1;
    if (w == 0) w = 1;
    if (h == 0) h = 1;

    put_u32(ihdr, h);
    put_u32(ihdr, w);
    put_u16(ihdr, nc);
    ihdr.push_back(static_cast<char>(bpc));  // bits per component
    ihdr.push_back(static_cast<char>(7));    // compression type (7 = wavelet)
    ihdr.push_back(static_cast<char>(0));    // colour space unknown
    ihdr.push_back(static_cast<char>(0));    // intellectual property

    std::string jp2h;
    put_box(jp2h, "ihdr", ihdr);
    put_box(container, "jp2h", jp2h);
  }

  // ---- jp2c: the contiguous codestream box carries the fuzz bytes verbatim ----
  {
    std::string jp2c(reinterpret_cast<const char *>(data), size);
    put_box(container, "jp2c", jp2c);
  }

  Magick::Blob blob(container.data(), container.size());

  Magick::Image image;
  try {
    // Force the JP2 container branch in ReadJP2Image (IsJ2K false path).
    image.magick("JP2");
    image.read(blob);
    // If decode succeeded, touch the decoded dimensions to keep driving the
    // reader's post-decode work along the same route on the fixed build.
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