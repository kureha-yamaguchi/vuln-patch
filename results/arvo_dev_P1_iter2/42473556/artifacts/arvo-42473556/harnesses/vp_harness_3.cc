#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// MagickWand public C API — a different public entry point than Magick++.
#include <MagickWand/MagickWand.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Keep the PoC bytes-to-API mapping intact: the whole buffer is the blob.
  // We take one leading control byte ONLY to choose among the extra option
  // paths; the blob fed to the decoder is still the full (data,size) so the
  // seeded PoC reaches ReadJP2Image unmodified when mutations preserve it.
  // To preserve the exact seed mapping for the anchor call, we always try the
  // full buffer first via BlobToImage-equivalent, then explore variants.

  // ----- Route A: MagickWand public API (NEW ROUTE) -----
  // MagickReadImageBlob -> BlobToImage -> ReadImage -> ReadJP2Image
  {
    MagickWandGenesis();
    MagickWand *wand = NewMagickWand();
    if (wand != (MagickWand *) NULL) {
      // Force the JP2 codestream coder so the j2k path (ff 4f ff 51 ...) is
      // selected deterministically regardless of blob-detected magick.
      (void) MagickSetImageFormat(wand, "J2K");

      // Drive the full fuzzed buffer through the wand blob reader.
      MagickBooleanType ok =
          MagickReadImageBlob(wand, (const void *) data, size);

      if (ok != MagickFalse) {
        // Touch the decoded raster a bit to exercise pixel paths after decode.
        (void) MagickGetImageWidth(wand);
        (void) MagickGetImageHeight(wand);
      }
      wand = DestroyMagickWand(wand);
    }
    MagickWandTerminus();
  }

  // ----- Route B: Magick++ with ping/scene option paths (variant) -----
  // Exercises the (image->ping) and (number_scenes/scene) branches in
  // ReadJP2Image that the generic reference harness never sets, driving the
  // same bytes down opj_get_decoded_tile / ping paths instead of opj_decode.
  {
    const Magick::Blob blob(static_cast<const void *>(data), size);

    // Variant 1: ping read (image->ping == MagickTrue path).
    try {
      Magick::Image image;
      image.magick("JP2");
      image.ping(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }

    // Variant 2: force a specific scene so opj_get_decoded_tile is used.
    try {
      Magick::Image image;
      image.magick("J2K");
      image.subImage(1);
      image.subRange(1);
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }

    // Variant 3: plain read with explicit JPT codec selection path.
    try {
      Magick::Image image;
      image.magick("JPT");
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"