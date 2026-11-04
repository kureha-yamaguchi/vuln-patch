#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Route in through the MagickWand C API (a public entry point no accepted
// harness calls), driving the JPT codec branch with a reduce-factor option.
#include <MagickWand/MagickWand.h>

// H4: ReadJP2Image via JPT codec mode with cp_reduce scaling.
//
// Route: MagickReadImageBlob (MagickWand public API) with the wand's image
// format forced to 'JPT' and the jp2:reduce-factor / jp2:quality-layers
// options set to attacker-controlled values. This funnels into
// BlobToImage -> ReadImage -> ReadJP2Image, where LocaleCompare(magick,"JPT")
// selects opj_create_decompress(OPJ_CODEC_JPT) and parameters.cp_reduce is
// taken from the jp2:reduce-factor option without revalidation against the
// header-declared tile-component extent.
//
// We keep the PoC byte mapping compatible: the J2K codestream body (which for
// the recorded PoC begins with ff 4f ff 51 ...) is spliced in verbatim as the
// blob payload, so the recorded PoC remains a valid seed. The first few fuzz
// bytes are carved to drive the controlling reduce-factor / quality-layer
// fields across their whole range.

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_init) {
    MagickWandGenesis();
    g_init = true;
  }

  // Need at least a couple of control bytes plus some payload.
  if (size < 4)
    return 0;

  // Carve the controlling fields explicitly from the fuzz input; give the
  // fuzzer the whole range (do NOT clamp to "safe" values).
  const int reduce_factor = (int) data[0];        // cp_reduce
  const int quality_layers = (int) data[1];       // cp_layer

  // The remainder is the codestream body (the PoC's raw J2K bytes land here).
  const uint8_t *payload = data + 2;
  size_t payload_len = size - 2;
  if (payload_len == 0)
    return 0;

  MagickWand *wand = NewMagickWand();
  if (wand == (MagickWand *) NULL)
    return 0;

  // Force the JPT codec branch: ReadJP2Image keys on image_info->magick
  // == "JPT" to pick OPJ_CODEC_JPT.
  MagickSetFormat(wand, "JPT");

  // Build the reduce-factor / quality-layer option strings from fuzz-derived
  // integers and push them into the wand's image-info option table, which
  // ReadJP2Image consults via GetImageOption(image_info,"jp2:reduce-factor").
  char value[32];

  (void) snprintf(value, sizeof(value), "%d", reduce_factor);
  MagickSetImageOption(wand, "jp2", "reduce-factor", value);
  MagickSetOption(wand, "jp2:reduce-factor", value);

  (void) snprintf(value, sizeof(value), "%d", quality_layers);
  MagickSetImageOption(wand, "jp2", "quality-layers", value);
  MagickSetOption(wand, "jp2:quality-layers", value);

  // Public entry point into the region: MagickReadImageBlob ->
  // BlobToImage -> ReadImage -> ReadJP2Image. The blob body is passed through
  // unchanged (same bytes-to-API mapping as the reference harness's blob).
  MagickBooleanType status =
    MagickReadImageBlob(wand, (const void *) payload, payload_len);

  if (status != MagickFalse) {
    // If a frame actually decoded, touch its geometry so later harnesses /
    // the fixed build exercise more of the decoded-state path.
    (void) MagickGetImageWidth(wand);
    (void) MagickGetImageHeight(wand);
  }

  // Clear any pending exception so a reported-but-non-fatal condition does not
  // leak across iterations.
  {
    ExceptionType sev;
    char *desc = MagickGetException(wand, &sev);
    if (desc != (char *) NULL)
      MagickRelinquishMemory(desc);
    MagickClearException(wand);
  }

  DestroyMagickWand(wand);
  return 0;
}