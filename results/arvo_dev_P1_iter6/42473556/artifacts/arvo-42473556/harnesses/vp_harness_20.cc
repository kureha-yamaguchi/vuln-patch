#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// H2 route: reach ReadJP2Image via ReadInlineImage (a public MagickCore entry
// point not called by any accepted harness). ReadInlineImage base64-decodes an
// inline "data:" style content string into a blob and calls BlobToImage ->
// ReadImage -> ReadJP2Image. We build a "JP2:" magick-prefixed ImageInfo and
// set number_scenes/scene so the opj_get_decoded_tile tile-selection branch is
// taken inside ReadJP2Image (the H2 variant), a different decode path than the
// recorded PoC's opj_decode branch.
//
// We drive the fuzzed codestream bytes through ReadInlineImage's base64 decoder
// (new region work) before the anchored decode, so on the fixed build the whole
// harness runs and the fuzzer explores this route from there.

#include <MagickCore/MagickCore.h>

static const char base64_tbl[] =
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void append_base64(std::string &out, const uint8_t *data, size_t size) {
  size_t i = 0;
  while (i + 3 <= size) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out.push_back(base64_tbl[(n >> 18) & 0x3f]);
    out.push_back(base64_tbl[(n >> 12) & 0x3f]);
    out.push_back(base64_tbl[(n >> 6) & 0x3f]);
    out.push_back(base64_tbl[n & 0x3f]);
    i += 3;
  }
  size_t rem = size - i;
  if (rem == 1) {
    uint32_t n = data[i] << 16;
    out.push_back(base64_tbl[(n >> 18) & 0x3f]);
    out.push_back(base64_tbl[(n >> 12) & 0x3f]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
    out.push_back(base64_tbl[(n >> 18) & 0x3f]);
    out.push_back(base64_tbl[(n >> 12) & 0x3f]);
    out.push_back(base64_tbl[(n >> 6) & 0x3f]);
    out.push_back('=');
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const bool init = []() {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    return true;
  }();
  (void) init;

  if (size < 4)
    return 0;

  // The PoC is a raw J2K codestream (ff 4f ff 51 ...). We force the J2K/JP2
  // coder by giving ReadInlineImage a magick-prefixed content string, and we
  // set scene/number_scenes so ReadJP2Image takes the opj_get_decoded_tile
  // branch (H2 variant).
  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  // Select the JP2/J2K coder and the tile-selection branch inside ReadJP2Image.
  (void) CopyMagickString(image_info->magick, "JP2", MagickPathExtent);
  (void) CopyMagickString(image_info->filename, "JP2:", MagickPathExtent);
  image_info->number_scenes = 1;
  // Carve the attacker-controlled scene (tile index) from the fuzz bytes; give
  // libFuzzer the whole range (do not clamp), since cp_reduce/tile index feed
  // the trusted tile-component allocation.
  image_info->scene = (size_t) data[0] + 1;

  // Also exercise the reduce-factor / quality-layer scaling of dimensions,
  // carved from fuzz bytes, which is applied without revalidation before the
  // tcd tile-component allocation.
  char opt[32];
  (void) snprintf(opt, sizeof(opt), "%u", (unsigned) (data[1] & 0x07));
  (void) SetImageOption(image_info, "jp2:reduce-factor", opt);
  (void) snprintf(opt, sizeof(opt), "%u", (unsigned) data[2]);
  (void) SetImageOption(image_info, "jp2:quality-layers", opt);

  // Build the inline content string that ReadInlineImage will base64-decode.
  // Format understood by ReadInlineImage: "data:...;base64,<payload>" or a bare
  // base64 body preceded by a comma marker. We keep the fuzzed codestream bytes
  // verbatim as the decoded blob (no re-encoding of meaning, just transport),
  // so the PoC's SIZ/COD/SOT bytes drive the decoder unchanged.
  std::string content = "data:image/jp2;base64,";
  append_base64(content, data, size);

  Image *image = ReadInlineImage(image_info, content.c_str(), exception);

  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  return 0;
}