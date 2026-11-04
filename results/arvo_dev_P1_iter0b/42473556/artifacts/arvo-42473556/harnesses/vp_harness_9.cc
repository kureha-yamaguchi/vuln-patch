#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug harness for the ROOT CAUSE behind
//   heap-buffer-overflow @ ReadJP2Image (coders/jp2.c:463)
//
// Root cause: ReadJP2Image reads image samples from an openjpeg-decoded
// tile buffer (opj_alloc_tile_component_data) while trusting the image
// geometry (image->columns/rows/number_of_components) that was derived
// separately from the codestream header.  When the header-advertised
// geometry does not match what the tile buffer actually holds, the loop
// in ReadJP2Image indexes past the end of the component data.
//
// The already-known crash walks the plain Image::read(blob) ->
// BlobToImage -> ReadImage -> ReadJP2Image path (JP2/J2K autodetected).
//
// This harness explores the SAME region through DIFFERENT entry paths /
// call sequences so the stack to any fault differs:
//
//   (A) force the "JPT" magick so ReadJP2Image takes the
//       OPJ_CODEC_JPT branch (different codec setup) rather than the
//       autodetected J2K/JP2 branch the PoC walks;
//
//   (B) drive the scene/tile branch by setting number_scenes/scene,
//       which routes ReadJP2Image through opj_get_decoded_tile instead
//       of opj_decode -- a different innermost decode call;
//
//   (C) drive the extract/sub-region branch (opj_set_decode_area) by
//       requesting a crop geometry before read, exercising the
//       image->columns/rows != 0 path;
//
//   (D) an oracle that no sanitizer performs: after a *successful*
//       read, the geometry the decoder reported must be self-consistent
//       with the pixel storage the library allocated for it.  A fix that
//       merely clamps the overflow read without reconciling geometry vs.
//       storage would still produce an image whose reported dimensions
//       disagree with reality -- we catch that here.
//
// We keep the reference harness's bytes->Blob mapping intact (the first
// two uint16 are consumed exactly as crop_fuzzer.cc does) so the recorded
// PoC remains a valid seed, then diverge in how the parsed state is used.

static void try_read(Magick::Image &image, const Magick::Blob &blob,
                     const char *magick) {
  try {
    if (magick != nullptr)
      image.magick(magick);
    image.read(blob);
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the exact byte->API mapping of the reference harness so the
  // recorded PoC stays a valid seed.
  uint16_t Width;
  uint16_t Height;
  if (size < (sizeof(Width) + sizeof(Height)))
    return 0;
  Width = *reinterpret_cast<const uint16_t *>(data);
  Height = *reinterpret_cast<const uint16_t *>(data + sizeof(Width));
  const size_t off = sizeof(Width) + sizeof(Height);
  const Magick::Blob blob(data + off, size - off);

  // A selector byte derived from the input chooses which alternate route
  // the same bytes get driven through.  Derived from carved geometry so
  // the fuzzer can steer it; defaults keep the PoC's own route reachable.
  const unsigned route = (unsigned)(Width ^ Height) & 0x3u;

  switch (route) {
    case 0: {
      // (A) JPT codec branch -- different opj codec setup inside
      // ReadJP2Image than the autodetected J2K path the PoC walks.
      Magick::Image image;
      try_read(image, blob, "JPT");
      break;
    }
    case 1: {
      // (B) scene/tile branch: request a specific scene so ReadJP2Image
      // routes through opj_get_decoded_tile instead of opj_decode.
      Magick::Image image;
      try {
        image.subImage(1);          // image_info->scene
        image.subRange(1);          // image_info->number_scenes
        image.magick("JP2");
        image.read(blob);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      break;
    }
    case 2: {
      // (C) extract/sub-region branch: a non-zero crop geometry forces
      // image->columns/rows != 0 inside ReadJP2Image, exercising
      // opj_set_decode_area.
      Magick::Image image;
      try {
        unsigned w = (Width & 0x3f) + 1;
        unsigned h = (Height & 0x3f) + 1;
        Magick::Geometry g(w, h);
        image.crop(g);              // seeds extract_info before read
        image.magick("J2K");
        image.read(blob);
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }
      break;
    }
    default: {
      // (D) default: plain read, then a geometry/storage consistency
      // oracle that no sanitizer performs.
      Magick::Image image;
      bool ok = false;
      try {
        image.read(blob);
        ok = true;
      } catch (Magick::Exception &) {
      } catch (std::exception &) {
      }

      if (ok) {
        // Reconcile the geometry the decoder reported against what the
        // library will actually let us address.  For any correct reader,
        // reported columns/rows must be reachable storage; a reader that
        // overflows the component buffer (the root cause here) would
        // leave columns/rows > the committed pixel region.
        size_t cols = 0, rows = 0;
        try {
          cols = image.columns();
          rows = image.rows();
        } catch (...) {
          break;
        }

        if (cols != 0 && rows != 0) {
          // Touch the extreme corner pixel through the public pixel API.
          // If geometry disagrees with storage, getConstPixels / the
          // subsequent access will mismatch what columns()/rows() claim.
          try {
            Magick::Image probe(image);
            const Magick::Quantum *px =
                probe.getConstPixels(0, 0, cols, rows);
            // getConstPixels is documented to return a region of exactly
            // cols*rows pixels for the requested extent.  A null return
            // for a non-empty, in-bounds request means the reported
            // geometry is inconsistent with the backing cache -- i.e. the
            // decoder committed a geometry it cannot actually back.
            if (px == nullptr) {
              fprintf(stderr,
                      "[oracle:jp2-geom-storage] image reports %zux%zu but "
                      "getConstPixels(0,0,%zu,%zu) returned NULL\n",
                      cols, rows, cols, rows);
              std::abort();
            }
          } catch (Magick::Exception &) {
            // A thrown exception here is a legitimate rejection, not a
            // sibling bug -- do not fire the oracle on it.
          } catch (std::exception &) {
          }
        }
      }
      break;
    }
  }

  return 0;
}

#include "travis.cc"