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
// Root cause (from the crash report): ReadJP2Image hands the whole blob to
// OpenJPEG, which sizes a tile-component buffer from the attacker-controlled
// codestream header (opj_alloc_tile_component_data) and then reads 4-byte
// samples out of that buffer in the copy-back loop inside ReadJP2Image at
// jp2.c:463. The assumption being violated is that the declared image
// geometry / tile sizing agrees with the amount of decoded data OpenJPEG
// actually produces, so the per-pixel READ of size 4 walks off the end.
//
// The reference harness (crop_fuzzer) only ever drove image.read()+crop()
// generically. Here we:
//   * KEEP the exact bytes-to-API mapping the PoC was shaped for: the PoC is
//     a raw JP2/J2K codestream and must land verbatim in a Blob passed to a
//     read path. We force the JP2 coder so the magick-less blob is routed
//     into ReadJP2Image regardless of SetImageInfo's sniffing.
//   * EXPLORE the uncovered crash-frame Magick::Image::read(const Blob&) and
//     drive the same parsed state through additional post-decode API calls
//     that themselves consume the (possibly mis-sized) pixel region:
//     ping-only read, geometry-area extraction, pixel access, re-reads.
//   * ADD an oracle that no sanitizer performs: after a successful decode,
//     the reported image geometry must be self-consistent and non-zero when
//     the decoder claims to have produced pixels. A geometry of zero-area
//     combined with a live pixel cache is exactly the state that lets a
//     sized-from-header / filled-from-data mismatch read past the buffer.

static Magick::Image decode_blob(const Magick::Blob &blob, bool force_jp2,
                                 bool ping, const char *scene_opt) {
  Magick::Image image;
  if (ping)
    image.ping(true);
  if (force_jp2)
    image.magick("JP2");
  if (scene_opt != nullptr)
    image.defineValue("jp2", "quality-layers", scene_opt);
  image.read(blob);
  return image;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve a couple of mode bits from the tail so mutation can steer the
  // exploration without disturbing the leading codestream bytes the PoC
  // relies on. The whole buffer is still passed verbatim as the blob.
  const uint8_t mode = data[size - 1];
  const bool force_jp2 = (mode & 0x01) != 0;
  const bool do_ping = (mode & 0x02) != 0;
  const bool do_extract = (mode & 0x04) != 0;
  const bool do_pixels = (mode & 0x08) != 0;

  // Anchor: the PoC bytes become the Blob exactly as read() expects them.
  const Magick::Blob blob(data, size);

  // Primary path: the uncovered crash frame Magick::Image::read(const Blob&),
  // routed into ReadJP2Image by forcing the JP2 coder.
  try {
    Magick::Image image = decode_blob(blob, force_jp2, do_ping, nullptr);

    const size_t cols = image.columns();
    const size_t rows = image.rows();

    // Oracle: a decoder that reports a non-empty raster must also report a
    // consistent, bounded geometry. If columns/rows are zero yet the image
    // claims to be valid (and we didn't ping), the pixel region that
    // downstream consumers index is sized inconsistently with the decoded
    // data -- the very mismatch that underlies the JP2 overflow. Report it
    // rather than waiting for a crash that a partial fix may have masked.
    if (!do_ping && image.isValid()) {
      if ((cols == 0) != (rows == 0)) {
        fprintf(stderr,
                "[oracle:jp2-geom] inconsistent geometry cols=%zu rows=%zu\n",
                cols, rows);
        std::abort();
      }
    }

    // Explore: drive the decoded (possibly mis-sized) state through calls the
    // reference harness never made, each of which reads the pixel region.
    if (!do_ping && image.isValid() && cols != 0 && rows != 0) {
      if (do_extract) {
        // Extraction geometry derived from the same header-controlled dims;
        // exercises opj_set_decode_area / cropping against the real extent.
        size_t gw = (cols > 1) ? cols / 2 + 1 : 1;
        size_t gh = (rows > 1) ? rows / 2 + 1 : 1;
        Magick::Image copy(image);
        copy.crop(Magick::Geometry(gw, gh, 0, 0));
      }
      if (do_pixels) {
        // Touch the raster directly; a short buffer is read here if the
        // sizing assumption was violated.
        Magick::Image copy(image);
        copy.modifyImage();
        const Magick::PixelPacket *px =
            copy.getConstPixels(0, 0, copy.columns(), copy.rows());
        if (px != nullptr) {
          volatile unsigned long sink = 0;
          size_t n = copy.columns() * copy.rows();
          for (size_t i = 0; i < n; i++)
            sink += px[i].red;
          (void) sink;
        }
      }
    }
  } catch (Magick::Exception &) {
    // Library-rejected input: not a finding.
  } catch (std::exception &) {
    // STL-level failure from the binding layer: not our target.
  }

  // Second path: re-read with the opposite ping setting to exercise the
  // "image->ping == MagickFalse" branch divergence inside ReadJP2Image, and
  // to catch state-dependent decode mismatches on repeated use.
  try {
    Magick::Image image2 = decode_blob(blob, force_jp2, !do_ping, "1");
    (void) image2.columns();
  } catch (Magick::Exception &) {
  } catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"