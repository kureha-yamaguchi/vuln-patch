#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image hands the raw blob to
// OpenJPEG, which allocates a tile component buffer sized from the codestream
// header (opj_alloc_tile_component_data) and then reads past it during tile
// decode. The vulnerable assumption is that the dimensions/precision/tile
// geometry declared in the SIZ/other markers are consistent with the amount of
// data actually present. ANY route that drives this same malformed codestream
// into ImageMagick's JP2 reader exercises the same assumption.
//
// This set already walked the Image::read(Blob) -> BlobToImage -> ReadImage
// path. To add evidence we drive the SAME input shape through a DIFFERENT
// entry/call sequence of the touched region:
//   * force the magick format explicitly (J2K / JP2 / JPT), so SetImageInfo
//     format sniffing is bypassed and the codec is chosen by image_info->magick
//     (the LocaleCompare("JPT")/IsJ2K branches in ReadJP2Image take different
//     arms than on the default path);
//   * exercise the "ping" (header-only) mode and the per-scene / extract
//     (opj_set_decode_area / opj_get_decoded_tile) paths, which are distinct
//     call sequences into the same OpenJPEG tile machinery;
//   * add a metamorphic oracle: if a header-only ping succeeds and reports a
//     geometry, re-reading the SAME bytes must report the SAME geometry -- a
//     relation any correct reader must satisfy, independent of pixel decode.
//
// The main anchor (Image::read on the raw blob) still runs so the recorded PoC
// remains a valid seed.

static bool pingGeometry(const Magick::Blob &blob, const char *magick,
                         size_t &cols, size_t &rows, bool &ok)
{
  ok = false;
  try {
    Magick::Image img;
    if (magick != nullptr)
      img.magick(magick);
    img.ping(blob);
    cols = img.columns();
    rows = img.rows();
    ok = true;
    return true;
  } catch (Magick::Exception &) {
    return false;
  } catch (std::exception &) {
    return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve a tiny control prefix, but keep the PoC mapping intact: the first two
  // control bytes select behaviour, the remaining bytes are the blob payload.
  // The recorded PoC starts with ff 4f ... (a raw J2K codestream); when the
  // mutator keeps those bytes as payload the reader still receives them.
  const uint8_t ctrl = data[0];
  const uint8_t mode = data[1];

  // Use the whole input as the payload for the anchor path so the seeded PoC
  // reaches ReadJP2Image unchanged (matches the reference bytes-to-API map).
  const Magick::Blob fullBlob(data, size);

  // And a variant that strips the 2-byte control prefix, for the alternate
  // format-forced routes.
  const Magick::Blob tailBlob(size > 2 ? data + 2 : data,
                              size > 2 ? size - 2 : size);

  // -------------------------------------------------------------------------
  // EXPLORE FIRST: drive the same codestream through alternate entry points
  // and the header-only metamorphic oracle BEFORE the original anchor call, so
  // this coverage is reached on the vulnerable build even though the anchor
  // crashes.
  // -------------------------------------------------------------------------

  // Pick a format string to force the codec-selection branch inside
  // ReadJP2Image (JPT vs J2K vs JP2 arms).
  const char *forced = nullptr;
  switch (ctrl & 0x03) {
    case 0: forced = "J2K"; break;
    case 1: forced = "JP2"; break;
    case 2: forced = "JPT"; break;
    default: forced = nullptr; break;  // let format sniffing decide
  }

  // Metamorphic oracle: ping the same bytes twice (different Image objects).
  // A correct header parser is deterministic -- the reported geometry must be
  // identical across two independent pings of identical input. If not, the
  // reader's header-derived state leaked or depended on uninitialised memory.
  {
    size_t c1 = 0, r1 = 0, c2 = 0, r2 = 0;
    bool ok1 = false, ok2 = false;
    pingGeometry(tailBlob, forced, c1, r1, ok1);
    pingGeometry(tailBlob, forced, c2, r2, ok2);
    if (ok1 && ok2) {
      if (c1 != c2 || r1 != r2) {
        fprintf(stderr,
                "[oracle:jp2-ping-nondeterministic] ping geometry differs "
                "across identical input: (%zux%zu) vs (%zux%zu)\n",
                c1, r1, c2, r2);
        std::abort();
      }
    }
  }

  // Exercise the extract/scene call sequences into the OpenJPEG tile machinery.
  // These take the opj_set_decode_area / opj_get_decoded_tile arms of
  // ReadJP2Image rather than the plain opj_decode arm the original PoC hit, so
  // the stack to any tile-buffer fault differs.
  if (mode & 0x01) {
    try {
      Magick::Image img;
      if (forced != nullptr)
        img.magick(forced);
      // Request a sub-region -> image->columns/rows set -> opj_set_decode_area.
      img.size(Magick::Geometry(1 + (mode >> 1), 1 + (ctrl >> 2)));
      img.read(tailBlob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  if (mode & 0x02) {
    try {
      Magick::Image img;
      if (forced != nullptr)
        img.magick(forced);
      // Select a specific scene -> opj_get_decoded_tile path.
      img.subImage(0);
      img.subRange(1);
      img.read(tailBlob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // Header-only read (ping) of the full/forced blob -- distinct from pixel
  // decode; reaches opj_read_header without the tile decode that the PoC hit.
  if (mode & 0x04) {
    try {
      Magick::Image img;
      if (forced != nullptr)
        img.magick(forced);
      img.ping(tailBlob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // -------------------------------------------------------------------------
  // ANCHOR: the original path, on the unmodified bytes, so the recorded PoC
  // remains a valid seed for this harness.
  // -------------------------------------------------------------------------
  try {
    Magick::Image image;
    image.read(fullBlob);
    // A cheap transform that forces full pixel materialisation along a slightly
    // different post-decode path than crop.
    image.flip();
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"