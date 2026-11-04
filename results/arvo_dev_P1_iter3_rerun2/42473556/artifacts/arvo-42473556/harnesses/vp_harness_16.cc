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

// H4: reach ReadJP2Image via a container coder's BlobToImage re-entry.
// The EPT coder (coders/ept.c -> ReadEPTImage) parses an encapsulated
// PostScript header that names an embedded TIFF preview and a PostScript
// section; it then calls BlobToImage on the carved sub-blob, dispatching
// it back through ReadImage. By placing the fuzzed J2K codestream as the
// embedded payload (and letting SetImageInfo re-detect its real format),
// the same header-trusted tile/component geometry overflow becomes
// reachable through an unrelated container entry point rather than the
// direct JP2 reader path the PoC used.

// EPT (DOS EPS) binary header layout used by ReadEPTImage:
//   magick  : 0xC5 0xD0 0xD3 0xC6   (4 bytes)
//   postscript_offset  (uint32 LE)
//   postscript_length  (uint32 LE)
//   wmf_offset         (uint32 LE)
//   wmf_length         (uint32 LE)
//   tiff_offset        (uint32 LE)
//   tiff_length        (uint32 LE)
//   checksum           (uint16 LE)
static void put_u32_le(std::vector<uint8_t> &v, uint32_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
  v.push_back((uint8_t)((x >> 16) & 0xff));
  v.push_back((uint8_t)((x >> 24) & 0xff));
}
static void put_u16_le(std::vector<uint8_t> &v, uint16_t x) {
  v.push_back((uint8_t)(x & 0xff));
  v.push_back((uint8_t)((x >> 8) & 0xff));
}

static std::vector<uint8_t> build_ept(const uint8_t *payload, size_t plen) {
  std::vector<uint8_t> v;
  // 30-byte header
  v.push_back(0xC5); v.push_back(0xD0); v.push_back(0xD3); v.push_back(0xC6);
  const uint32_t header_size = 30;
  // Put the J2K codestream into both the PostScript section and the TIFF
  // preview slot so ReadEPTImage carves it out and hands it to BlobToImage,
  // where SetImageInfo re-detects the real embedded format.
  uint32_t ps_offset = header_size;
  uint32_t ps_length = (uint32_t)plen;
  uint32_t wmf_offset = 0;
  uint32_t wmf_length = 0;
  uint32_t tiff_offset = header_size;
  uint32_t tiff_length = (uint32_t)plen;
  put_u32_le(v, ps_offset);
  put_u32_le(v, ps_length);
  put_u32_le(v, wmf_offset);
  put_u32_le(v, wmf_length);
  put_u32_le(v, tiff_offset);
  put_u32_le(v, tiff_length);
  put_u16_le(v, 0xFFFF);
  v.insert(v.end(), payload, payload + plen);
  return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a 1-byte route selector so the fuzzer can steer between the
  // direct inner-codestream route and the EPT container re-entry route.
  // The remainder is the payload; its PoC seed is the raw J2K codestream.
  if (size < 2)
    return 0;

  const uint8_t selector = data[0];
  const uint8_t *payload = data + 1;
  const size_t plen = size - 1;
  if (plen == 0)
    return 0;

  // Route A (new route via container coder): wrap the payload in an EPT
  // container and read it. ReadEPTImage -> BlobToImage -> ReadImage ->
  // (SetImageInfo re-detects the embedded J2K) -> ReadJP2Image, exercising
  // the same trusted-geometry tile allocation/index assumption through a
  // different entry path the JP2-specific fix would not cover.
  if ((selector & 0x01) == 0) {
    std::vector<uint8_t> ept = build_ept(payload, plen);
    Magick::Blob blob(ept.data(), ept.size());
    Magick::Image image;
    try {
      image.magick("EPT");       // force the container coder for re-entry
      image.read(blob);
      // Touch geometry so decode (not just ping) is driven if it survived.
      (void)image.columns();
      (void)image.rows();
    } catch (Magick::Exception &) {
      return 0;
    } catch (std::exception &) {
      return 0;
    }
    return 0;
  }

  // Route B (anchor): hand the raw payload straight to Image::read(Blob),
  // preserving the reference harness's bytes-to-API mapping so the recorded
  // PoC remains a valid seed and reaches ReadJP2Image directly. This keeps
  // the harness anchored while Route A explores the sibling route.
  {
    Magick::Blob blob(payload, plen);
    Magick::Image image;
    try {
      // Let the fuzzer also push the extract/decode-area and tile branches
      // by occasionally forcing explicit JP2 handling and options.
      if (selector & 0x02)
        image.magick("JP2");
      if (selector & 0x04)
        image.defineValue("jp2", "reduce-factor", "0");
      if (selector & 0x08)
        image.defineValue("jp2", "quality-layers", "1");
      image.read(blob);
      (void)image.columns();
      (void)image.rows();
    } catch (Magick::Exception &) {
      return 0;
    } catch (std::exception &) {
      return 0;
    }
  }

  return 0;
}