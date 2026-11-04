#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Reach the MagickCore C API for the ReadImages public entry point.
#include <MagickCore/MagickCore.h>

#include "utils.cc"

// Build a JP2 (boxed) file-format container around a fuzzer-controlled
// codestream so opj_create_decompress(OPJ_CODEC_JP2) is selected inside
// ReadJP2Image (H3 dialect, different from the PoC's raw ff 4f J2K).
static void AppendBox(std::vector<uint8_t> &out, const char type[4],
                      const uint8_t *payload, size_t plen) {
  uint32_t boxlen = (uint32_t)(8 + plen);
  out.push_back((boxlen >> 24) & 0xff);
  out.push_back((boxlen >> 16) & 0xff);
  out.push_back((boxlen >> 8) & 0xff);
  out.push_back(boxlen & 0xff);
  out.push_back((uint8_t)type[0]);
  out.push_back((uint8_t)type[1]);
  out.push_back((uint8_t)type[2]);
  out.push_back((uint8_t)type[3]);
  if (plen)
    out.insert(out.end(), payload, payload + plen);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis("fuzzer", MagickCore::MagickFalse);
    initialized = true;
  }

  if (size < 4)
    return 0;

  // Carve reduce-factor from the first byte: give the fuzzer the full range
  // of cp_reduce so the header-driven tile-component allocation is scaled by
  // an attacker-controlled value (the controlling field named in the brief).
  unsigned reduce = (unsigned)data[0];
  // Carve quality-layers from the second byte, also unclamped.
  unsigned layers = (unsigned)data[1];

  // Remaining bytes form the inner JP2 codestream (SIZ/COD/tile data).
  const uint8_t *cs = data + 2;
  size_t cslen = size - 2;

  std::vector<uint8_t> jp2;

  // JP2 signature box: length 0x0000000C, type "jP  ", payload 0x0D0A870A.
  {
    static const uint8_t sig_payload[4] = {0x0D, 0x0A, 0x87, 0x0A};
    AppendBox(jp2, "jP  ", sig_payload, sizeof(sig_payload));
  }

  // File Type box "ftyp": brand "jp2 ", minor version 0, compat "jp2 ".
  {
    static const uint8_t ftyp_payload[] = {
        'j', 'p', '2', ' ',          // major brand
        0x00, 0x00, 0x00, 0x00,      // minor version
        'j', 'p', '2', ' '           // compatibility list
    };
    AppendBox(jp2, "ftyp", ftyp_payload, sizeof(ftyp_payload));
  }

  // JP2 Header super-box "jp2h" containing an Image Header box "ihdr".
  // ihdr: height, width, nc, bpc, C, UnkC, IPR  (14 bytes).
  // Give the dimensions a plausible but minimal shape; the real sizes that
  // drive tcd allocation come from the inner codestream SIZ marker, which the
  // fuzzer owns below.
  {
    std::vector<uint8_t> ihdr;
    static const uint8_t ihdr_payload[] = {
        0x00, 0x00, 0x00, 0x01,  // height = 1
        0x00, 0x00, 0x00, 0x01,  // width  = 1
        0x00, 0x01,              // nc = 1
        0x07,                    // bpc = 8-bit unsigned
        0x07,                    // C = wavelet / JPEG2000 compression
        0x00,                    // UnkC
        0x00                     // IPR
    };
    std::vector<uint8_t> jp2h;
    AppendBox(jp2h, "ihdr", ihdr_payload, sizeof(ihdr_payload));
    AppendBox(jp2, "jp2h", jp2h.data(), jp2h.size());
  }

  // Contiguous Codestream box "jp2c" wrapping the fuzzer-owned codestream.
  AppendBox(jp2, "jp2c", cs, cslen);

  Magick::Blob blob(jp2.data(), jp2.size());

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

  // Write the boxed JP2 to a temporary file resource so we can exercise the
  // ReadImages() public entry point (filename based), a route no accepted
  // harness walks, which dispatches into ReadImage -> the JP2 coder.
  char tmpfile[MagickPathExtent];
  (void) MagickCore::CopyMagickString(tmpfile, "jp2-XXXXXX", MagickPathExtent);

  // Prefer the in-memory BlobToFile helper to create a unique file.
  MagickCore::MagickBooleanType wrote =
      MagickCore::BlobToFile(tmpfile, jp2.data(), jp2.size(), exception);

  if (wrote != MagickCore::MagickFalse) {
    MagickCore::ImageInfo *read_info = MagickCore::CloneImageInfo(image_info);

    // Force the JP2 coder regardless of the on-disk signature and feed the
    // attacker-controlled reduce-factor / quality-layers options straight into
    // the decode parameters that scale the unchecked tile allocation.
    (void) MagickCore::CopyMagickString(read_info->magick, "JP2",
                                        MagickPathExtent);

    char numbuf[32];
    snprintf(numbuf, sizeof(numbuf), "%u", reduce);
    (void) MagickCore::SetImageOption(read_info, "jp2:reduce-factor", numbuf);
    snprintf(numbuf, sizeof(numbuf), "%u", layers);
    (void) MagickCore::SetImageOption(read_info, "jp2:quality-layers", numbuf);

    // Construct an explicit JP2-prefixed filename for the ReadImages entry.
    char filename[MagickPathExtent];
    snprintf(filename, sizeof(filename), "jp2:%s", tmpfile);
    (void) MagickCore::CopyMagickString(read_info->filename, filename,
                                        MagickPathExtent);

    // NEW ROUTE: ReadImages() public entry (not exercised by the set).
    MagickCore::Image *images =
        MagickCore::ReadImages(read_info, filename, exception);
    if (images != (MagickCore::Image *) NULL)
      images = MagickCore::DestroyImageList(images);

    read_info = MagickCore::DestroyImageInfo(read_info);
    (void) MagickCore::RelinquishUniqueFileResource(tmpfile);
  }

  image_info = MagickCore::DestroyImageInfo(image_info);
  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"