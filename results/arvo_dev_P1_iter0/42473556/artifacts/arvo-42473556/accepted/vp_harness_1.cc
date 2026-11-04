#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow in ReadJP2Image.
//
// Root cause: ReadJP2Image hands the raw blob to OpenJPEG, which sizes a tile
// component buffer from codestream header fields (opj_alloc_tile_component_data)
// and then reads past it during tile decode (opj_tcd_decode_tile) when the
// declared tile/component geometry is inconsistent with the actual coded data.
// The MagickCore frames above (BlobToImage -> ReadImage) do not validate the
// JP2/J2K geometry, so any blob that reaches ReadJP2Image with a malformed
// codestream is a potential sibling.
//
// The reference harness maps bytes -> Magick::Blob -> Image::read(Blob). We keep
// that exact mapping so the recorded PoC remains a valid seed, then EXPLORE:
//  - force the JP2/J2K coder regardless of what SetImageInfo guesses, so the
//    PoC's bare codestream still routes through ReadJP2Image;
//  - exercise sibling entry paths (ping-only read, scene/tile extraction via
//    ImageInfo options) that drive the same OpenJPEG decode along code the
//    generic crop harness never touches.

static void try_read(const Magick::Blob &blob, const char *magick,
                     bool ping, const char *scene) {
  try {
    Magick::Image image;
    if (magick != (const char *) NULL)
      image.magick(magick);
    if (ping)
      image.ping(blob);
    else {
      if (scene != (const char *) NULL) {
        // Drive scene/tile extraction path (opj_get_decoded_tile).
        image.defineValue("jp2", "quality-layers", "1");
        image.subImage(1);
        image.subRange(1);
      }
      image.read(blob);
    }
  } catch (Magick::Exception &) {
    // Library rejected the input; not a sibling of interest.
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // One control byte selects which decode path we drive; the remainder is the
  // payload handed to the API exactly as the reference harness does (raw blob,
  // no re-encoding). The seed PoC survives mutation of this control byte.
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  const size_t payload_len = size - 1;

  if (payload_len == 0)
    return 0;

  const Magick::Blob blob(payload, payload_len);

  // Pick a coder hint so even a bare codestream reaches ReadJP2Image. The
  // actual JP2 codec branch inside ReadJP2Image is chosen from the magic bytes,
  // so IsJ2K() still governs J2K vs JP2 vs JPT internally.
  switch (mode & 0x03) {
    case 0:
      // Let SetImageInfo auto-detect (matches reference harness behaviour).
      try_read(blob, (const char *) NULL, /*ping=*/false, (const char *) NULL);
      break;
    case 1:
      // Force J2K codestream interpretation.
      try_read(blob, "J2K", /*ping=*/false, (const char *) NULL);
      break;
    case 2:
      // Force JP2 container interpretation.
      try_read(blob, "JP2", /*ping=*/false, (const char *) NULL);
      break;
    case 3:
      // Force JPT (JPIP) path.
      try_read(blob, "JPT", /*ping=*/false, (const char *) NULL);
      break;
  }

  // Sibling path: ping-only read exercises the header/geometry handling without
  // full pixel decode, probing whether the overflow reproduces earlier.
  if (mode & 0x04)
    try_read(blob, "J2K", /*ping=*/true, (const char *) NULL);

  // Sibling path: scene/tile extraction drives opj_get_decoded_tile instead of
  // opj_decode, a different route into opj_alloc_tile_component_data.
  if (mode & 0x08)
    try_read(blob, "JP2", /*ping=*/false, "tile");

  return 0;
}

#include "travis.cc"