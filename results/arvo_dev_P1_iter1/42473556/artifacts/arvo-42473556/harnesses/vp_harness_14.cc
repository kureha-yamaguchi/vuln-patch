#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"

// Sibling-path probe for the JP2 heap-buffer-overflow root cause.
//
// ROOT CAUSE (from the crash report): the JP2/OpenJPEG decode path sizes a tile
// component buffer in opj_alloc_tile_component_data() from codestream-declared
// tile/component geometry, but ReadJP2Image reads from that buffer assuming the
// geometry agrees with what it later iterates over. A codestream whose declared
// geometry disagrees with the allocated size overruns the buffer. The faulting
// read happens inside ReadJP2Image after a successful opj_read_header+opj_decode.
//
// The already-walked path is:  Image::read(Blob) -> BlobToImage -> ReadImage ->
// ReadJP2Image, using the default "opj_decode" (whole-image) branch.
//
// This harness deliberately routes the SAME input shape through a DIFFERENT
// branch of ReadJP2Image and through DIFFERENT sibling entry points of the
// region, so the stack to any fault differs from the recorded one:
//
//   (A) Force the "single decoded tile" branch inside ReadJP2Image by setting
//       number_scenes/scene on the ImageInfo (via Magick++ subimage option).
//       That drives opj_get_decoded_tile() instead of opj_decode() -- a
//       different OpenJPEG call path reaching the same tile-component buffer.
//   (B) Force the "ping" (header-only) branch by setting ping=true, exercising
//       the geometry-without-decode path of ReadImage/ReadJP2Image.
//   (C) Metamorphic / consistency oracle: for a header-only read that succeeds,
//       the reported columns/rows must be non-zero and the subsequent full read
//       (if it succeeds) must agree on geometry. A correct decoder cannot report
//       a frame whose declared geometry the pixel cache then cannot satisfy.
//
// The PoC bytes map to the API exactly as the reference harness does: the first
// 4 bytes are the width/height words it carves, the rest is the JP2 blob. We
// keep that mapping so the seed stays valid, but we do NOT call crop().

static void probePing(const Magick::Blob &blob) {
  // Header-only read: drives ReadJP2Image's ping branch (no opj_decode).
  Magick::Image image;
  try {
    image.ping(blob);
  } catch (Magick::Exception &) {
    return;
  } catch (std::exception &) {
    return;
  }

  // Oracle: a successfully pinged image must have a self-consistent geometry.
  // If the decoder reports columns/rows, they must be representable as a size.
  size_t c = 0, r = 0;
  try {
    c = image.columns();
    r = image.rows();
  } catch (...) {
    return;
  }
  // A frame reported present (either dimension non-zero) but with the other
  // dimension zero is an inconsistent geometry no correct decoder should emit.
  if ((c != 0 && r == 0) || (r != 0 && c == 0)) {
    fprintf(stderr,
            "[oracle:jp2-geometry-inconsistent] ping reported columns=%zu "
            "rows=%zu (one zero, one non-zero)\n",
            c, r);
    std::abort();
  }
}

static void probeSubimage(const Magick::Blob &blob, unsigned scene) {
  // Drives the opj_get_decoded_tile() branch of ReadJP2Image by requesting a
  // specific sub-image/scene. This reaches the same tile-component buffer via a
  // different OpenJPEG decode entry than the already-covered opj_decode() path.
  Magick::Image image;
  try {
    image.subImage(scene);
    image.subRange(1);
    image.read(blob);
  } catch (Magick::Exception &) {
    return;
  } catch (std::exception &) {
    return;
  }
}

static void probeFull(const Magick::Blob &blob) {
  // The canonical full-decode path, but we additionally cross-check geometry
  // against a header-only read to catch decoders that claim a size they cannot
  // actually produce.
  Magick::Image image;
  size_t pc = 0, pr = 0;
  bool haveHeader = false;
  try {
    Magick::Image hdr;
    hdr.ping(blob);
    pc = hdr.columns();
    pr = hdr.rows();
    haveHeader = true;
  } catch (...) {
    haveHeader = false;
  }

  try {
    image.read(blob);
  } catch (Magick::Exception &) {
    return;
  } catch (std::exception &) {
    return;
  }

  if (haveHeader) {
    size_t c = 0, r = 0;
    try {
      c = image.columns();
      r = image.rows();
    } catch (...) {
      return;
    }
    // Metamorphic relation: header-declared geometry and full-decode geometry
    // must agree for any correct decoder. Disagreement means the size used to
    // allocate buffers differs from the size used to populate pixels -- exactly
    // the class of mismatch behind the tile-component overflow.
    if (pc != 0 && pr != 0 && c != 0 && r != 0 && (pc != c || pr != r)) {
      fprintf(stderr,
              "[oracle:jp2-ping-vs-read-geometry] ping=%zux%zu read=%zux%zu "
              "disagree\n",
              pc, pr, c, r);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping so the recorded PoC stays
  // a valid seed: first 2+2 bytes are width/height words, remainder is the blob.
  const size_t header = sizeof(uint16_t) + sizeof(uint16_t);
  if (size < header)
    return 0;

  uint16_t w, h;
  memcpy(&w, data, sizeof(w));
  memcpy(&h, data + sizeof(w), sizeof(h));

  const uint8_t *payload = data + header;
  const size_t payloadLen = size - header;
  if (payloadLen == 0)
    return 0;

  Magick::Blob blob(payload, payloadLen);

  // EXPLORE BEFORE ANCHOR: run the sibling branches first so that on the fixed
  // build their coverage counts, and so any fault they hit lands on a distinct
  // stack from the already-known opj_decode() overflow.

  // (B) ping / header-only branch of ReadJP2Image.
  probePing(blob);

  // (A) opj_get_decoded_tile() branch, selected via the carved width word to
  //     vary which tile index is requested under mutation.
  {
    unsigned scene = static_cast<unsigned>(w);
    // Clamp to a small range so we mostly request the first few tiles.
    probeSubimage(blob, scene & 0x7);
  }

  // Also try height-derived scene to widen the explored tile indices.
  probeSubimage(blob, static_cast<unsigned>(h) & 0x3);

  // (C) Full decode with the ping-vs-read geometry oracle. This still walks the
  //     region but adds a check no sanitizer performs.
  probeFull(blob);

  return 0;
}

#include "travis.cc"