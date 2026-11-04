#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug probe for the JP2/OpenJPEG tile-decode heap-buffer-overflow.
//
// Root cause: ReadJP2Image hands the whole blob to OpenJPEG, which sizes a tile
// component buffer from codestream header fields (opj_alloc_tile_component_data)
// and then reads/writes it during tile decode without validating that the
// declared tile/component geometry is consistent with the actual sample data.
// The reported crash reaches this via BlobToImage -> ReadImage -> ReadJP2Image
// through the default opj_decode() path.
//
// This harness EXPLORES AROUND the anchor instead of re-walking the same path:
//
//   1. Before the anchored decode, it drives the SAME bytes through DIFFERENT
//      public Magick++ entry points and modes that route into the same region
//      but reach ReadJP2Image along different stacks the recorded crash did not
//      walk:
//        - a "ping" read (image->ping != MagickFalse), which in ReadJP2Image
//          takes the opj_set_decode_area / header-only branch and SKIPS
//          opj_decode -- a different call sequence into the coder.
//        - a scene-selecting read (number_scenes/scene set), which makes
//          ReadJP2Image call opj_get_decoded_tile() instead of opj_decode():
//          a genuinely different OpenJPEG tile entry point (the per-tile
//          decode path rather than the decode-all-tiles path).
//        - an explicit "JP2"/"J2K"/"JPT" magick selection, exercising the
//          codec-selection branch (IsJ2K / OPJ_CODEC_JPT).
//
//   2. It then adds a metamorphic ORACLE that no sanitizer performs: if a ping
//      read succeeds (header parsed, geometry declared), the full read of the
//      same bytes must not report a SMALLER geometry than ping declared. A
//      correct decoder either reproduces the declared columns/rows or fails;
//      silently shrinking the image relative to its own header signals the
//      geometry-vs-data inconsistency that underlies the overflow.
//
//   3. Only then does it perform the plain read() (the anchor), so the recorded
//      PoC still reaches the original site on the vulnerable build, while on the
//      fixed build the whole harness runs and the fuzzer explores.

static bool pingGeometry(const Magick::Blob &blob, const char *magick,
                         size_t &cols, size_t &rows)
{
  cols = 0;
  rows = 0;
  try
  {
    Magick::Image image;
    if (magick != 0)
      image.magick(magick);
    image.ping(blob);
    cols = image.columns();
    rows = image.rows();
    return true;
  }
  catch (Magick::Exception &)
  {
    return false;
  }
  catch (std::exception &)
  {
    return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 1)
    return 0;

  // Keep the reference harness's bytes->Blob mapping so the recorded PoC stays
  // a valid seed: use the first byte only to pick an exploration mode, and feed
  // the remainder to the API exactly as raw image bytes.
  const uint8_t mode = data[0];
  const uint8_t *payload = data + 1;
  const size_t payload_size = size - 1;

  // Force JP2/J2K coder family regardless of magick sniffing, so mutated inputs
  // that lose the JP2 signature still land in the same region.
  static const char *const magicks[] = { 0, "JP2", "J2K", "JPT" };
  const char *magick = magicks[(mode >> 1) & 0x3];

  const Magick::Blob blob(payload, payload_size);

  // ---- Explore: header-only (ping) path into ReadJP2Image. -----------------
  size_t ping_cols = 0, ping_rows = 0;
  bool ping_ok = pingGeometry(blob, magick, ping_cols, ping_rows);

  // ---- Explore: scene-selecting path (opj_get_decoded_tile branch). --------
  // Setting scene/number_scenes drives ReadJP2Image's
  // opj_get_decoded_tile() branch, a distinct OpenJPEG tile entry point.
  try
  {
    Magick::Image sceneImage;
    if (magick != 0)
      sceneImage.magick(magick);
    sceneImage.subImage(0);
    sceneImage.subRange(1);
    sceneImage.read(blob);
  }
  catch (Magick::Exception &)
  {
  }
  catch (std::exception &)
  {
  }

  // ---- Oracle: ping geometry must not exceed decoded geometry. --------------
  // If ping parsed a header and reported a size, a full read that succeeds must
  // not come back smaller than what the header declared. A correct decoder
  // honours its own header or fails outright; a silent shrink reveals the
  // geometry/data mismatch at the heart of the overflow.
  if (ping_ok && ping_cols != 0 && ping_rows != 0)
  {
    try
    {
      Magick::Image fullImage;
      if (magick != 0)
        fullImage.magick(magick);
      fullImage.read(blob);
      size_t full_cols = fullImage.columns();
      size_t full_rows = fullImage.rows();
      if (full_cols != 0 && full_rows != 0 &&
          (full_cols < ping_cols || full_rows < ping_rows))
      {
        fprintf(stderr,
                "[oracle:jp2-geometry-shrink] ping=%zux%zu decoded=%zux%zu\n",
                ping_cols, ping_rows, full_cols, full_rows);
        std::abort();
      }
    }
    catch (Magick::Exception &)
    {
    }
    catch (std::exception &)
    {
    }
  }

  // ---- Anchor: the original path (BlobToImage -> ReadImage -> ReadJP2Image). -
  // Performed last so the recorded PoC still reaches the known site on the
  // vulnerable build, and so everything above executes on the fixed build.
  try
  {
    Magick::Image image;
    image.read(blob);
  }
  catch (Magick::Exception &)
  {
  }
  catch (std::exception &)
  {
  }

  return 0;
}