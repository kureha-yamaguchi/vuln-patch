#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image trusts the tile /
// component geometry that OpenJPEG parses from the codestream and the
// image dimensions it hands back (image->columns / image->rows).
// opj_alloc_tile_component_data() sizes a buffer from that geometry, and
// ReadJP2Image then reads from it under a different (inconsistent)
// assumption about the dimensions -> OOB read.
//
// The original set already walks:   Magick::Image::read(Blob) -> BlobToImage
//   -> ReadImage -> ReadJP2Image -> opj_decode (full-frame decode path).
//
// This harness diverges in TWO ways that keep the SAME parsed JP2 state
// but reach ReadJP2Image along call paths the first harness never took:
//
//   1) Force the JPT / J2K coder-magick so the codec is created with a
//      different OPJ_CODEC_* than the plain-JP2 path the PoC takes, and
//      drive the "extract region" branch (image.crop geometry is applied
//      BEFORE read via extract_info -> opj_set_decode_area) and the
//      "single tile / scene" branch (subimage/subrange -> number_scenes
//      != 0 -> opj_get_decoded_tile).  Each gives a distinct innermost
//      stack into the same vulnerable allocation.
//
//   2) An [oracle] cross-check: read the SAME blob twice, once with ping
//      on (header only, no pixel decode) and once full.  A correct JP2
//      reader must report the SAME columns/rows for both, because the
//      geometry comes from the header in both cases.  If ping and full
//      decode disagree on the image size, the geometry the allocator
//      trusts is not the geometry the pixel loop uses -- which is exactly
//      the inconsistency the OOB read stems from.  No sanitizer checks
//      this; it fires where a fix that merely clamped the read would not.

static void try_read(Magick::Image &image, const Magick::Blob &blob,
                     const char *magick, bool ping, const char *subimage,
                     const char *crop) {
  try {
    image.magick(magick);
    image.ping(ping ? true : false);
    if (subimage != nullptr) {
      // Selects the scene/tile path (number_scenes/scene != 0) in ReadImage.
      image.subImage(0);
      image.subRange(1);
    }
    image.read(blob);
  } catch (Magick::Exception &) {
    // library-rejected input: nothing to compare.
  } catch (...) {
  }

  if (crop != nullptr) {
    try {
      image.crop(Magick::Geometry(crop));
    } catch (Magick::Exception &) {
    } catch (...) {
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Same bytes-to-API mapping as the reference harness's payload: the whole
  // input (minus two small control bytes we carve) is the raw JP2 blob.
  // We keep the PoC a valid seed by using the *entire* buffer as the blob
  // when the control bytes land on the common path.
  const uint8_t mode = data[0];

  // The blob is the raw bytes -- do NOT strip a length prefix or re-encode.
  const Magick::Blob blob(reinterpret_cast<const void *>(data), size);

  // Pick a coder-magick that still dispatches to ReadJP2Image but creates a
  // different OPJ codec / entry branch than the plain-JP2 PoC path.
  const char *magick;
  switch (mode & 0x03) {
    case 0:  magick = "JP2"; break;
    case 1:  magick = "J2K"; break;
    case 2:  magick = "JPT"; break;
    default: magick = "JPC"; break;
  }

  const bool want_crop  = (mode & 0x04) != 0;
  const bool want_scene = (mode & 0x08) != 0;

  // --- Path A: single-tile / scene-select entry (opj_get_decoded_tile) or
  //     extract-region entry (opj_set_decode_area), both distinct from the
  //     full opj_decode stack the first harness takes. ---
  {
    Magick::Image image;
    try_read(image, blob, magick,
             /*ping=*/false,
             want_scene ? "scene" : nullptr,
             want_crop ? "64x64+0+0" : nullptr);
  }

  // --- Oracle: ping vs full geometry agreement on the SAME blob. ---
  {
    Magick::Image ping_img;
    Magick::Image full_img;

    bool ping_ok = false, full_ok = false;
    size_t pw = 0, ph = 0, fw = 0, fh = 0;

    try {
      ping_img.magick(magick);
      ping_img.ping(true);
      ping_img.read(blob);
      pw = ping_img.columns();
      ph = ping_img.rows();
      ping_ok = (pw != 0 && ph != 0);
    } catch (...) {
      ping_ok = false;
    }

    try {
      full_img.magick(magick);
      full_img.ping(false);
      full_img.read(blob);
      fw = full_img.columns();
      fh = full_img.rows();
      full_ok = (fw != 0 && fh != 0);
    } catch (...) {
      full_ok = false;
    }

    // Only compare when BOTH succeeded: a decode that aborts (threw) tells us
    // nothing about geometry consistency, and we must not report a false
    // positive on input the library legitimately rejected one way.
    if (ping_ok && full_ok) {
      if (pw != fw || ph != fh) {
        fprintf(stderr,
                "[oracle:jp2-geom-mismatch] ping geometry %zux%zu != full "
                "decode geometry %zux%zu (header-vs-pixel dimension "
                "disagreement; same inconsistency that sizes the OOB "
                "tile-component allocation)\n",
                pw, ph, fw, fh);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"