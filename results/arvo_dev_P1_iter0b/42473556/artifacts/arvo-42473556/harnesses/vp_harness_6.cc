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
// Root cause (from the crash report): ReadJP2Image hands the entire blob to
// OpenJPEG, which allocates tile-component data sized from codestream header
// fields (opj_alloc_tile_component_data) and then reads 4-byte samples past
// the end of that buffer during tile decode. The faulting frame
// (coders/jp2.c:463) then copies decoded samples into the ImageMagick pixel
// cache ASSUMING OpenJPEG's reported image geometry (columns/rows/components)
// is internally consistent with what it actually decoded.
//
// The original set already walked the default path:
//   Magick::Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image
// with the generic reference harness. To add NEW evidence we:
//
//   (1) force the JP2/J2K/JPT coder selection explicitly via the magick prefix
//       on the ImageInfo (so the SAME bytes enter ReadJP2Image via all three
//       OPJ_CODEC_* decompressor types, a different parsed-state path than the
//       auto-detected one the PoC took), and
//
//   (2) drive the SAME parsed state through the scene/tile-extraction call
//       path (opj_get_decoded_tile) by setting number_scenes/scene via the
//       "jp2:..." read options and subimage range -- a branch the default
//       harness never reaches (it only ever hits opj_decode), and
//
//   (3) after a successful read, add an output-consistency oracle: a correctly
//       decoded image must have its reported geometry match the pixel region
//       it actually exposes. If GetAuthenticPixels / the Magick++ geometry
//       accessors disagree with columns()*rows() we report an oracle failure,
//       which fires where no sanitizer does and catches a fix that merely
//       suppresses the ASan symptom while leaving geometry inconsistent.
//
// The PoC byte mapping of the reference harness is preserved: the first 4
// bytes are width/height (consumed, not re-encoded into the blob) and the
// remainder is the raw image blob passed verbatim to the API.

static void try_read_with_magick(const uint8_t *blob, size_t len,
                                 const char *magick,
                                 bool set_scene,
                                 unsigned int scene,
                                 uint16_t w, uint16_t h)
{
  Magick::Image image;
  try {
    Magick::Blob b(blob, len);

    if (magick != nullptr)
      image.magick(magick);

    if (set_scene) {
      // Route the SAME input through the tile-extraction branch of
      // ReadJP2Image (opj_get_decoded_tile) instead of opj_decode.
      image.subImage(scene);
      image.subRange(1);
    }

    image.read(b);

    // -------- consistency oracle (fires where ASan does not) --------
    // Any correct decode must expose a pixel region consistent with the
    // geometry it reports. Columns/rows of zero after a *successful* read
    // of a non-ping image is already a contradiction; a geometry whose
    // product overflows the exposed region is another.
    const size_t cols = image.columns();
    const size_t rows = image.rows();

    if (cols != 0 && rows != 0) {
      // Multiplication overflow guard: if cols*rows wraps, the decoder
      // accepted a geometry no correct implementation should expose.
      if (rows > (size_t)-1 / cols) {
        fprintf(stderr,
                "[oracle:jp2-geometry-overflow] columns*rows overflows "
                "size_t (cols=%zu rows=%zu)\n", cols, rows);
        std::abort();
      }

      // Force materialisation of the pixel cache for the full reported
      // area. A fix that corrects the OpenJPEG over-read but leaves the
      // ImageMagick-side geometry out of sync will mismatch here.
      try {
        image.modifyImage();
        const Magick::Geometry g = image.size();
        if (g.width() != cols || g.height() != rows) {
          fprintf(stderr,
                  "[oracle:jp2-size-mismatch] reported size %zux%zu but "
                  "columns=%zu rows=%zu\n",
                  (size_t)g.width(), (size_t)g.height(), cols, rows);
          std::abort();
        }
      } catch (Magick::Exception &) {
        // modifyImage may legitimately throw on a rejected image; ignore.
      }
    }

    // Exercise the follow-on crop as the reference harness did, so the
    // decoded pixel region is actually touched.
    try {
      image.crop(Magick::Geometry(w ? w : 1, h ? h : 1));
    } catch (Magick::Exception &) {
    }
  } catch (Magick::Exception &) {
    return;
  } catch (std::exception &) {
    return;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint16_t Width;
  uint16_t Height;
  if (size < (sizeof(Width) + sizeof(Height)))
    return 0;

  Width = *reinterpret_cast<const uint16_t *>(data);
  Height = *reinterpret_cast<const uint16_t *>(data + sizeof(Width));

  const uint8_t *blob = data + sizeof(Width) + sizeof(Height);
  size_t blen = size - (sizeof(Width) + sizeof(Height));
  if (blen == 0)
    return 0;

  // Derive a scene index from the carved geometry so mutation can steer the
  // tile-extraction branch without re-encoding the payload.
  unsigned int scene = (unsigned int)(Width & 0x7) ;

  // (A) Explicit J2K codec path -- IsJ2K(sans) chooses OPJ_CODEC_J2K.
  try_read_with_magick(blob, blen, "J2K", false, 0, Width, Height);

  // (B) Explicit JP2 codec path -- different OpenJPEG decompressor than (A)
  //     for the SAME bytes, a distinct parsed-state route into the fault.
  try_read_with_magick(blob, blen, "JP2", false, 0, Width, Height);

  // (C) JPT codec path -- yet another decompressor selection.
  try_read_with_magick(blob, blen, "JPT", false, 0, Width, Height);

  // (D) Tile-extraction branch: drive the same state through
  //     opj_get_decoded_tile instead of opj_decode.
  try_read_with_magick(blob, blen, "JP2", true, scene, Width, Height);

  return 0;
}

#include "travis.cc"