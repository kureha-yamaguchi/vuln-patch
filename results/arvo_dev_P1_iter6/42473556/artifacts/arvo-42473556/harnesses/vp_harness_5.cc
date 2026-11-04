#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Keep the project's own fuzz include block VERBATIM and FIRST.
#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// MagickWand public C API: a DIFFERENT public entry point into the region
// (MagickReadImageBlob -> ReadImage -> ReadJP2Image) than the Magick++ path.
#include <MagickWand/MagickWand.h>

#include "utils.cc"

// H4 route: drive a JPT/J2K-like codestream through the MagickWand public C API
// with the magick coerced to "JPT" and the jp2:reduce-factor option set to an
// attacker-controlled (unclamped) value, so ReadJP2Image selects
// OPJ_CODEC_JPT and applies cp_reduce scaling to header-driven tile-component
// dimensions without revalidation.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Minimal header: 4 bytes of control fields + codestream body.
  if (size < 8)
    return 0;

  // Carve controlling fields from the fuzz bytes; give libFuzzer the full range
  // (no clamping to "safe" values).
  const uint16_t reduce = *reinterpret_cast<const uint16_t *>(data);
  const uint16_t layers = *reinterpret_cast<const uint16_t *>(data + 2);

  const uint8_t *body = data + 4;
  const size_t body_len = size - 4;

  // Build the codestream container in the harness: force the J2K SOC marker
  // (ff 4f ff 51 ...) so the codec takes the raw-codestream branch even when
  // JPT is requested; splice the fuzz bytes behind it.
  static const unsigned char kJ2KMagic[2] = {0xff, 0x4f};
  const size_t blob_len = sizeof(kJ2KMagic) + body_len;
  unsigned char *blob = static_cast<unsigned char *>(malloc(blob_len));
  if (blob == NULL)
    return 0;
  memcpy(blob, kJ2KMagic, sizeof(kJ2KMagic));
  memcpy(blob + sizeof(kJ2KMagic), body, body_len);

  // One-time library init.
  static bool initialized = false;
  if (!initialized) {
    MagickWandGenesis();
    initialized = true;
  }

  MagickWand *wand = NewMagickWand();
  if (wand == NULL) {
    free(blob);
    return 0;
  }

  // Coerce the format to JPT so ReadJP2Image uses OPJ_CODEC_JPT.
  MagickSetImageFormat(wand, "JPT");
  MagickSetFormat(wand, "JPT");
  MagickSetFilename(wand, "jpt:fuzz");

  // Set the reduce-factor / quality-layers options (attacker-controlled scaling
  // of header-driven dimensions). MagickSetOption maps directly to image
  // options that GetImageOption("jp2:reduce-factor") reads inside ReadJP2Image.
  char value[32];
  snprintf(value, sizeof(value), "%u", (unsigned)reduce);
  MagickSetOption(wand, "jp2:reduce-factor", value);

  snprintf(value, sizeof(value), "%u", (unsigned)layers);
  MagickSetOption(wand, "jp2:quality-layers", value);

  // Public MagickWand C entry: funnels into ReadImage -> ReadJP2Image.
  MagickReadImageBlob(wand, blob, blob_len);

  DestroyMagickWand(wand);
  free(blob);
  return 0;
}

#include "travis.cc"