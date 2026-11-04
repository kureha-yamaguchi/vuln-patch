#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Direct route into ReadJP2Image: feed the raw (data,size) bytes straight into
// Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage -> ReadJP2Image.
//
// The recorded PoC starts with 0xFF 0x4F 0xFF 0x51 (the SOC / SIZ marker of a
// raw J2K codestream). SetImageInfo sniffs this signature and dispatches to the
// JP2 coder, which hands the whole blob to OpenJPEG. The root cause lives in
// OpenJPEG's tile-component allocation (opj_alloc_tile_component_data) being
// sized from header-declared geometry that does not match the data actually
// decoded, producing an out-of-bounds read in ReadJP2Image when it copies the
// decoded samples back into the Magick image.
//
// The crop_fuzzer reference target split off the first 4 bytes as width/height
// before building the blob, which would corrupt the J2K signature. Here we pass
// the ENTIRE input to the blob so the SOC marker survives unmangled and the PoC
// remains a valid seed. We then exercise several sibling routes into the same
// region:
//   1) plain read(Blob) -- the most direct path.
//   2) read(Blob, magick) forcing the JP2 / J2K / JPT coder explicitly, which
//      selects a different opj_create_decompress() branch inside ReadJP2Image.
//   3) a ping-only read, which takes the image->ping == MagickTrue branch and
//      skips opj_decode but still allocates tile component data during header
//      processing.
// Each of these reaches ReadJP2Image along a path the fix may not have hardened.

static void tryRead(const Magick::Blob &blob, const char *magick, bool ping)
{
  try {
    Magick::Image image;
    if (ping)
      image.ping(blob);
    else {
      if (magick != (const char *) NULL)
        image.magick(magick);
      image.read(blob);
    }
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Anchor: the full input becomes the blob, preserving the J2K signature.
  const Magick::Blob blob(data, size);

  // 1) Most direct route: let SetImageInfo sniff the format.
  tryRead(blob, (const char *) NULL, false);

  // 2) Force the JP2 container coder explicitly.
  tryRead(blob, "JP2", false);

  // 3) Force the raw J2K codestream coder (matches the PoC's SOC marker).
  tryRead(blob, "J2K", false);

  // 4) Force the JPT (JPEG 2000 progression) coder -- selects OPJ_CODEC_JPT.
  tryRead(blob, "JPT", false);

  // 5) Ping path: image->ping == MagickTrue branch in ReadJP2Image.
  tryRead(blob, (const char *) NULL, true);

  return 0;
}

#include "travis.cc"