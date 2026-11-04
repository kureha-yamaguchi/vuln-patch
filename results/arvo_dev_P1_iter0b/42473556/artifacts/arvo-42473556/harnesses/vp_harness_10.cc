#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 decode region named in the crash report.
//
// Root cause (from the report): coders/jp2.c:ReadJP2Image trusts OpenJPEG's
// jp2_image geometry/tile component data layout when copying decoded samples
// into the ImageMagick pixel cache. OpenJPEG allocates tile-component data
// sized from the codestream's SIZ/COD markers, then ReadJP2Image walks it
// with its own column/row/component loop. When those two disagree, the read
// runs off the allocated component buffer (the heap-buffer-overflow READ).
//
// The already-walked path is: Blob -> Image::read -> BlobToImage -> ReadImage
// (magick auto-detected) -> ReadJP2Image -> opj_decode (full decode).
//
// This harness deliberately diverges in *entry path and call sequence* so the
// stack into the touched region differs:
//   1) Force the magick type explicitly ("JP2"/"J2K"/"JPT") instead of relying
//      on content-sniff SetImageInfo. This exercises the IsJ2K/LocaleCompare
//      branch selection in ReadJP2Image with a different codec choice than the
//      PoC picked, reaching opj_get_decoded_tile / single-tile paths.
//   2) Use image_info->scene / number_scenes (via subImage/subRange) so
//      ReadJP2Image takes the opj_get_decoded_tile branch rather than opj_decode
//      -- a different innermost call into tcd.c tile-component handling.
//   3) Use ping mode, which skips the pixel-copy loop, then a full read of the
//      same bytes: a metamorphic oracle that ping and full decode must agree on
//      the reported geometry. A fix that merely clamps the copy loop but leaves
//      the header geometry inconsistent is caught here with no sanitizer trip.
//
// The PoC seed maps unchanged: all bytes after a tiny header become the blob.

static const char *PickMagick(uint8_t sel) {
  switch (sel % 3) {
    case 0:  return "JP2";
    case 1:  return "J2K";
    default: return "JPT";
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve a small control header; remainder is the JP2/J2K payload.
  // Keep the payload = (data + 4) so that the recorded PoC (fed as the first
  // input) still lands as a near-identical codestream after the 4-byte header.
  if (size < 5)
    return 0;

  const uint8_t mode   = data[0];
  const uint8_t codec  = data[1];
  const uint16_t scene = static_cast<uint16_t>(data[2] | (data[3] << 8));

  const uint8_t *payload = data + 4;
  const size_t   paylen  = size - 4;

  const Magick::Blob blob(payload, paylen);

  const char *magick = PickMagick(codec);

  // --- Path A: explicit-magick ping read (header-only, no pixel copy) -------
  bool pingOk = false;
  size_t pingCols = 0, pingRows = 0;
  {
    Magick::Image image;
    try {
      image.magick(magick);
      image.ping(blob);          // routes Blob -> BlobToImage -> ReadImage
      pingCols = image.columns();
      pingRows = image.rows();
      pingOk = true;
    } catch (Magick::Exception &) {
      pingOk = false;
    } catch (std::exception &) {
      pingOk = false;
    }
  }

  // --- Path B: explicit-magick single-tile / scene-selected full read -------
  // Drives ReadJP2Image's opj_get_decoded_tile branch via number_scenes/scene.
  bool fullOk = false;
  size_t fullCols = 0, fullRows = 0;
  {
    Magick::Image image;
    try {
      image.magick(magick);
      // Select a specific scene/tile index -> ReadJP2Image scene branch.
      if (mode & 0x01) {
        image.subImage(scene);
        image.subRange(1);
      }
      image.read(blob);          // crash-frame entry point, different setup
      fullCols = image.columns();
      fullRows = image.rows();
      fullOk = true;

      // Exercise the just-decoded pixel region with an independent op so that
      // any under-sized/over-trusted geometry surfaces as a second access.
      if (mode & 0x02) {
        Magick::Geometry g(
            (fullCols ? (fullCols % 97) + 1 : 1),
            (fullRows ? (fullRows % 97) + 1 : 1));
        image.crop(g);
      }
    } catch (Magick::Exception &) {
      fullOk = false;
    } catch (std::exception &) {
      fullOk = false;
    }
  }

  // --- Metamorphic oracle: ping vs full geometry agreement ------------------
  // For any correct JP2/J2K decoder, header-only (ping) geometry must match the
  // geometry obtained by full decode of the identical bytes. A fix that caps
  // the pixel-copy loop to the allocated tile-component size but still reports
  // the oversized SIZ-marker dimensions would make these disagree while no
  // sanitizer fires. Only compare when BOTH succeeded (library accepted input).
  if (pingOk && fullOk) {
    if (pingCols != fullCols || pingRows != fullRows) {
      fprintf(stderr,
              "[oracle:jp2-ping-vs-decode-geometry] ping=%zux%zu decode=%zux%zu\n",
              pingCols, pingRows, fullCols, fullRows);
      std::abort();
    }
  }

  // --- Idempotence-ish oracle: a second full read of the same blob must not
  // change reported geometry for a successful decode. Catches state that leaks
  // oversized geometry into a reused ImageInfo across reads.
  if (fullOk) {
    Magick::Image image2;
    try {
      image2.magick(magick);
      if (mode & 0x01) {
        image2.subImage(scene);
        image2.subRange(1);
      }
      image2.read(blob);
      if (image2.columns() != fullCols || image2.rows() != fullRows) {
        fprintf(stderr,
                "[oracle:jp2-decode-nondeterministic] first=%zux%zu second=%zux%zu\n",
                fullCols, fullRows, image2.columns(), image2.rows());
        std::abort();
      }
    } catch (Magick::Exception &) {
      // Second read rejecting what the first accepted is itself suspicious,
      // but not necessarily a bug (resource limits etc.) -- do not abort.
    } catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"