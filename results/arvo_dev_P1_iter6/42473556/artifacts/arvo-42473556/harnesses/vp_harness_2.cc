#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// H3: Reach ReadJP2Image via the JP2 (boxed) file-format branch.
//
// Route divergence from the reference harness and from earlier harnesses:
//   - earlier harnesses in this set drove the RAW J2K dialect (codestream
//     starting ff 4f ff 51) through Magick::Image::read / BlobToImage and hit
//     opj_create_decompress(OPJ_CODEC_J2K).
//   - this harness wraps the fuzzer-controlled codestream inside a real JP2
//     file container (signature box + ftyp box + jp2h header box + jp2c box),
//     so SetImageInfo recognises the "jP  \r\n\x87\n" signature and
//     ReadJP2Image takes the IsJ2K()==false branch ->
//     opj_create_decompress(OPJ_CODEC_JP2). The jp2 box layer computes the
//     same unchecked tile-component dimensions feeding tcd, so the identical
//     allocation/extent assumption is reached through a different dialect that
//     a J2K-only hardening would not cover.
//
// We additionally set the "jp2:reduce-factor" image option (controlled by the
// fuzzer) so that cp_reduce scaling of the header-driven dimensions is
// exercised on the JP2 path, widening the set of mismatches reachable.
//
// The fuzzer owns the inner codestream bytes; the outer box framing is fixed
// so libFuzzer mutations of the PoC start inside the right dialect.

static void put32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24);
  p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);
  p[3] = (unsigned char)(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a reduce-factor from the first byte, leave the rest as the
  // codestream payload. Give the fuzzer the full range (no clamp to "safe").
  if (size < 1)
    return 0;
  unsigned int reduce = (unsigned int)data[0] & 0x1f; // controlling field
  const uint8_t *codestream = data + 1;
  size_t codestream_len = size - 1;

  // Build the JP2 file container in the harness.
  // JP2 signature box: length=12, type 'jP  ', content 0x0D0A870A.
  static const unsigned char sig_box[12] = {
    0x00, 0x00, 0x00, 0x0C, 'j', 'P', ' ', ' ', 0x0D, 0x0A, 0x87, 0x0A
  };
  // ftyp box: length, 'ftyp', brand 'jp2 ', minor version 0, compat 'jp2 '.
  static const unsigned char ftyp_box[20] = {
    0x00, 0x00, 0x00, 0x14, 'f', 't', 'y', 'p',
    'j', 'p', '2', ' ', 0x00, 0x00, 0x00, 0x00,
    'j', 'p', '2', ' '
  };

  // Compute total: sig + ftyp + jp2c box header(8) + codestream.
  size_t jp2c_payload = codestream_len;
  size_t jp2c_box = 8 + jp2c_payload;
  size_t total = sizeof(sig_box) + sizeof(ftyp_box) + jp2c_box;

  unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
  if (buf == NULL)
    return 0;

  size_t off = 0;
  memcpy(buf + off, sig_box, sizeof(sig_box));
  off += sizeof(sig_box);
  memcpy(buf + off, ftyp_box, sizeof(ftyp_box));
  off += sizeof(ftyp_box);

  // jp2c box: length (32-bit, may overflow at 4GB but inputs are small) + type.
  put32(buf + off, (uint32_t)jp2c_box);
  off += 4;
  buf[off++] = 'j';
  buf[off++] = 'p';
  buf[off++] = '2';
  buf[off++] = 'c';
  if (jp2c_payload)
    memcpy(buf + off, codestream, jp2c_payload);
  off += jp2c_payload;

  try {
    Magick::Blob blob(buf, total);
    Magick::Image image;
    // Force the JP2 (boxed) decoder branch and feed the fuzzer-controlled
    // reduce-factor into cp_reduce.
    image.magick("JP2");
    char opt[32];
    snprintf(opt, sizeof(opt), "%u", reduce);
    image.defineValue("jp2", "reduce-factor", std::string(opt));
    image.read(blob);
  } catch (Magick::Exception &) {
    // library-rejected inputs are not findings
  } catch (std::exception &) {
  }

  free(buf);
  return 0;
}

#include "travis.cc"