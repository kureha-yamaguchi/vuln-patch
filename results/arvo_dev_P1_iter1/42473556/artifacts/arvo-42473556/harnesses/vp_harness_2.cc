#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image hands the whole blob to
// OpenJPEG, which sizes a tile-component buffer from attacker-controlled
// codestream header fields (opj_alloc_tile_component_data), then ReadJP2Image
// reads back pixel data assuming the decoded image geometry matches what it
// expected — a mismatch between the OpenJPEG-sized allocation and the
// MagickCore-side read loop produces an OOB read at coders/jp2.c:463.
//
// The reference crop_fuzzer maps (data,size) -> Blob -> Image::read(blob).
// We KEEP that mapping exactly so the recorded PoC remains a valid seed, but:
//   * EXPLORE first by driving the SAME bytes through sibling read entry
//     points and format-forcing paths the reference harness never exercises
//     (forcing "JP2", "J2K", "JPT" magick, the ping path, the scene/extract
//     path) — this reaches ReadJP2Image along code paths the fix did not have
//     to harden;
//   * only then ANCHOR with the plain Image::read(blob) that reproduces the
//     known site;
//   * add a metamorphic oracle: re-reading the identical blob must yield the
//     same geometry — a decoder whose allocation/read loop desynchronises on
//     repeat decode (the exact root cause) will disagree.

static bool read_geometry(const Magick::Blob &blob, const char *magick,
                          bool ping, size_t scene,
                          size_t &cols, size_t &rows, bool &ok)
{
  ok = false;
  cols = rows = 0;
  try {
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    if (ping)
      image.ping(blob);
    else {
      if (scene != 0) {
        image.subImage(scene - 1);
        image.subRange(1);
      }
      image.read(blob);
    }
    cols = image.columns();
    rows = image.rows();
    ok = true;
  } catch (Magick::Exception &) {
    return false;
  } catch (std::exception &) {
    return false;
  }
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Same bytes-to-API mapping as the reference harness: the whole buffer is
  // the image blob (the recorded PoC is a bare JP2/J2K codestream).
  const Magick::Blob blob(data, size);

  // Use the first byte (which the fuzzer will mutate) to pick an exploration
  // mode BEFORE the anchoring read, so function coverage accrues on the fixed
  // build. On the vulnerable build the anchor crash may pre-empt later calls,
  // but these earlier calls still drive ReadJP2Image via different paths.
  const uint8_t selector = data[0];

  // ---- EXPLORE: sibling entry paths into ReadJP2Image / ReadImage ----

  // 1) Force the JP2 container coder explicitly (exercises the non-J2K
  //    opj_create_decompress(OPJ_CODEC_JP2) branch and header parsing).
  {
    try {
      Magick::Image image;
      image.magick("JP2");
      image.ping(blob);   // ping path: image->ping == MagickTrue branch
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // 2) Force the raw J2K codestream coder (the IsJ2K() branch in ReadJP2Image).
  {
    try {
      Magick::Image image;
      image.magick("J2K");
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // 3) Force the JPT coder path (LocaleCompare(..,"JPT")==0 branch, a distinct
  //    opj_create_decompress(OPJ_CODEC_JPT) decode route).
  if (selector & 0x01) {
    try {
      Magick::Image image;
      image.magick("JPT");
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // 4) Exercise the opj_get_decoded_tile() path (number_scenes/scene != 0).
  if (selector & 0x02) {
    try {
      Magick::Image image;
      image.magick("JP2");
      image.subImage(0);
      image.subRange(1);
      image.read(blob);
    } catch (Magick::Exception &) {
    } catch (std::exception &) {
    }
  }

  // ---- METAMORPHIC ORACLE ----
  // Any correct decoder is deterministic: decoding the same blob twice yields
  // the same geometry. A desync between the OpenJPEG-sized tile buffer and the
  // MagickCore read loop (the root cause) can surface as a non-deterministic
  // or inconsistent geometry across identical decodes. Compute both sides from
  // real library calls and only compare when both succeeded.
  {
    size_t c1 = 0, r1 = 0, c2 = 0, r2 = 0;
    bool ok1 = false, ok2 = false;
    read_geometry(blob, "JP2", /*ping=*/true, 0, c1, r1, ok1);
    read_geometry(blob, "JP2", /*ping=*/true, 0, c2, r2, ok2);
    if (ok1 && ok2 && (c1 != c2 || r1 != r2)) {
      fprintf(stderr,
              "[oracle:jp2-ping-determinism] geometry differs across "
              "identical ping decodes: %zux%zu vs %zux%zu\n",
              c1, r1, c2, r2);
      std::abort();
    }
  }

  // ---- ANCHOR: the exact reference mapping that reproduces the known site ----
  try {
    Magick::Image image;
    image.read(blob);
    // Touch pixels via a transform, as the reference harness does with crop,
    // so a decoded-but-corrupt image is actually materialised.
    image.crop(Magick::Geometry(image.columns(), image.rows()));
  } catch (Magick::Exception &) {
    return 0;
  } catch (std::exception &) {
    return 0;
  }

  return 0;
}