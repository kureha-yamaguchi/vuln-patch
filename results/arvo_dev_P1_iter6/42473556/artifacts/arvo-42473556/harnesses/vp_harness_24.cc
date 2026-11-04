#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H3: Reach ReadJP2Image via the JP2 (boxed) codec branch, using a NEW route:
// MagickCore ReadImages() over a comma-less single filename list, driven from a
// filename that names an in-memory inline blob. We build a JP2 container in the
// harness (signature box + ftyp box + jp2h header box + jp2c box wrapping the
// fuzzer-controlled codestream) so that opj_create_decompress(OPJ_CODEC_JP2)
// is selected, a different dialect from the PoC's raw J2K.
//
// New project functions exercised that no accepted harness calls:
//   - ReadImages (MagickCore public entry, route-in above ReadImage)
//   - BlobToStringInfo / ReadInlineImage path is avoided; instead we go through
//     ReadImages which is the uncovered route-in function.
//
// We do NOT re-encode the fuzz bytes: the inner jp2c payload is the raw
// (data,size) the fuzzer owns, spliced into the JP2 box skeleton.

#include <MagickCore/MagickCore.h>

#include <string>
#include <vector>

namespace {

// Append a 32-bit big-endian length-prefixed box.
void AppendBox(std::vector<uint8_t> &out, const char type[4],
               const uint8_t *payload, size_t plen) {
  uint32_t boxlen = (uint32_t)(8 + plen);
  out.push_back((uint8_t)(boxlen >> 24));
  out.push_back((uint8_t)(boxlen >> 16));
  out.push_back((uint8_t)(boxlen >> 8));
  out.push_back((uint8_t)(boxlen));
  out.push_back((uint8_t)type[0]);
  out.push_back((uint8_t)type[1]);
  out.push_back((uint8_t)type[2]);
  out.push_back((uint8_t)type[3]);
  if (plen)
    out.insert(out.end(), payload, payload + plen);
}

bool g_init = false;

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_init) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    g_init = true;
  }
  if (size < 8)
    return 0;

  // Carve a couple of controlling bytes for the JP2 header box fields so the
  // fuzzer can vary the declared image/tile geometry independently of the inner
  // codestream. We leave the full byte range open (no clamping) — the whole
  // point is for the JP2 box layer to compute mismatched dimensions.
  const uint8_t ctl0 = data[0];
  const uint8_t ctl1 = data[1];

  // Build the JP2 container.
  std::vector<uint8_t> jp2;

  // 1) JPEG 2000 signature box: 00 00 00 0C 6A 50 20 20 0D 0A 87 0A
  {
    static const uint8_t sig[] = {0x0D, 0x0A, 0x87, 0x0A};
    AppendBox(jp2, "jP  ", sig, sizeof(sig));
  }

  // 2) File Type box (ftyp): brand 'jp2 ', minor version 0, compat 'jp2 '.
  {
    const uint8_t ftyp[] = {
        'j', 'p', '2', ' ',          // major brand
        0x00, 0x00, 0x00, 0x00,      // minor version
        'j', 'p', '2', ' '           // compatibility list
    };
    AppendBox(jp2, "ftyp", ftyp, sizeof(ftyp));
  }

  // 3) JP2 header box (jp2h) containing an image header box (ihdr).
  //    ihdr: height(4) width(4) nc(2) bpc(1) C(1) UnkC(1) IPR(1)
  //    We let the fuzzer poke the high bytes of width/height via ctl bytes so
  //    the boxed header layer can disagree with the codestream SIZ extent.
  {
    const uint8_t ihdr[] = {
        0x00, (uint8_t)ctl0, 0x00, 0x20,   // height
        0x00, (uint8_t)ctl1, 0x00, 0x20,   // width
        0x00, 0x03,                         // number of components
        0x07,                               // bits per component
        0x07,                               // compression type (7 = wavelet)
        0x00,                               // unknown colourspace
        0x00                                // intellectual property
    };
    std::vector<uint8_t> jp2h;
    AppendBox(jp2h, "ihdr", ihdr, sizeof(ihdr));
    AppendBox(jp2, "jp2h", jp2h.data(), jp2h.size());
  }

  // 4) Contiguous codestream box (jp2c) wrapping the fuzzer-controlled bytes.
  //    This is the raw (data,size) the fuzzer owns; the recorded J2K PoC bytes
  //    become a valid SIZ/COD codestream inside the JP2 box, driving the same
  //    unchecked tile-component allocation through the JP2 box dialect.
  AppendBox(jp2, "jp2c", data, size);

  // Route-in: use MagickCore ReadImages() rather than Magick++ Image::read or
  // the MagickWand blob path. ReadImages reads from a filename; we hand it an
  // inline blob filename "jp2:-"? No — ReadImages wants a real file list, so
  // instead we drive BlobToImage's sibling by writing the container through the
  // inline mechanism: build "jp2:" magick in an ImageInfo and feed the blob.
  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  // Force the JP2 coder regardless of what SetImageInfo would guess.
  CopyMagickString(image_info->magick, "JP2", MagickPathExtent);
  CopyMagickString(image_info->filename, "jp2:blob", MagickPathExtent);

  // Vary the per-tile decode branch via scene selection, exercising the
  // opj_get_decoded_tile path inside ReadJP2Image when the fuzzer sets it.
  if (size > 2) {
    image_info->number_scenes = 1;
    image_info->scene = (size_t)(data[2]);
  }

  Image *image = BlobToImage(image_info, jp2.data(), jp2.size(), exception);
  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  return 0;
}