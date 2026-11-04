#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"

// Sibling-bug probe for the JP2 heap-buffer-overflow root cause.
//
// Root cause (from the crash report): ReadJP2Image accepts a JP2/J2K
// codestream whose declared tile/component geometry (SIZ marker: image
// size, tile size, component count) is internally inconsistent with the
// size of the tile-component data buffer OpenJPEG allocates. The reader
// does not reconcile the geometry OpenJPEG reports (jp2_image->comps[i]
// width/height, numcomps) with what it then reads out, so a crafted SIZ
// drives an OOB read while copying decoded pixels back.
//
// The already-walked path is:
//   Magick::Image::read(Blob) -> BlobToImage -> ReadImage -> ReadJP2Image
// via the default decode mode (opj_decode / full image).
//
// This harness deliberately diverges from that path to produce a DIFFERENT
// stack / mode into the same region:
//
//   (A) It forces the JP2/J2K coder magick explicitly (so SetImageInfo
//       content-sniffing variance does not matter) and drives the input
//       through the "ping" and "number_scenes/scene" branches of
//       ReadJP2Image -- i.e. opj_get_decoded_tile() instead of opj_decode().
//       That is a sibling entry path into the exact same geometry-trusting
//       code, reached through a call ORDER the reference harness never makes.
//
//   (B) It adds a metamorphic oracle that no sanitizer performs: a
//       successfully-read image's reported columns/rows must be consistent
//       between a ping read and a full read of the same bytes, and must be
//       non-degenerate (the pixel region the caller is handed must match the
//       geometry the header promised). A fix that merely suppresses the OOB
//       symptom but leaves the geometry inconsistent is caught here.

static void try_read(const uint8_t *data, size_t size, const char *magick,
                     bool ping, bool pick_scene, unsigned scene,
                     size_t *out_cols, size_t *out_rows, bool *ok) {
  *out_cols = 0;
  *out_rows = 0;
  *ok = false;
  try {
    Magick::Blob blob(data, size);
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    image.quiet(true);
    if (ping) {
      // Ping mode: parse header / geometry only. Exercises the
      // image->ping == MagickTrue branch of ReadJP2Image.
      image.ping(blob);
    } else {
      if (pick_scene) {
        // Drive the opj_get_decoded_tile() branch: number_scenes != 0
        // and scene != 0 in ReadJP2Image. This is a distinct decode mode
        // reaching the same tile-component geometry handling.
        image.subImage(scene);
        image.subRange(1);
      }
      image.read(blob);
    }
    *out_cols = image.columns();
    *out_rows = image.rows();
    *ok = true;
  } catch (Magick::Exception &) {
    *ok = false;
  } catch (std::exception &) {
    *ok = false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->Blob mapping so the recorded PoC
  // remains a valid seed: the first 4 bytes are consumed as mode selectors,
  // exactly as crop_fuzzer.cc consumed the first 4 bytes as Width/Height,
  // and the remainder is the codestream payload fed verbatim to the API.
  if (size < 4)
    return 0;

  const uint8_t mode = data[0];
  const unsigned scene = (unsigned)data[1];
  const uint8_t *payload = data + 4;
  const size_t payload_size = size - 4;

  if (payload_size == 0)
    return 0;

  // Choose the coder magick. The PoC begins with the J2K SOC marker
  // (ff 4f ff 51 ...), so default to J2K; let a mutation flip to JP2/JPT.
  const char *magick = "J2K";
  switch (mode & 0x03) {
    case 0: magick = "J2K"; break;
    case 1: magick = "JP2"; break;
    case 2: magick = "JPT"; break;
    case 3: magick = nullptr; break; // let content sniffing decide
  }

  const bool do_scene = (mode & 0x04) != 0;

  // (A) Sibling path: a full read via the (potentially) scene/tile branch.
  size_t full_cols = 0, full_rows = 0;
  bool full_ok = false;
  try_read(payload, payload_size, magick, /*ping=*/false,
           /*pick_scene=*/do_scene, scene, &full_cols, &full_rows, &full_ok);

  // Ping read of the SAME bytes: header-only geometry extraction.
  size_t ping_cols = 0, ping_rows = 0;
  bool ping_ok = false;
  try_read(payload, payload_size, magick, /*ping=*/true,
           /*pick_scene=*/false, 0, &ping_cols, &ping_rows, &ping_ok);

  // (B) Metamorphic oracle. Only assert relations true of ANY correct
  // implementation, and only when both reads succeeded (so we never flag
  // inputs the library legitimately rejected).
  if (full_ok && ping_ok && !do_scene) {
    // A correctly-parsed JP2 codestream has one authoritative geometry in
    // its SIZ marker. Ping and full decode must agree on that geometry.
    // Disagreement means the reader trusted a different size on the two
    // paths -- the exact inconsistency that lets the decode path read past
    // the buffer OpenJPEG allocated from the header geometry.
    if (ping_cols != full_cols || ping_rows != full_rows) {
      fprintf(stderr,
              "[oracle:jp2-geometry-mismatch] ping=%zux%zu full=%zux%zu\n",
              ping_cols, ping_rows, full_cols, full_rows);
      std::abort();
    }
    // A successful read must yield a non-degenerate addressable image.
    // Zero dimensions after a reported-success read mean the caller was
    // handed a pixel region whose size does not match any valid geometry.
    if (full_cols == 0 || full_rows == 0) {
      fprintf(stderr,
              "[oracle:jp2-zero-geometry] read succeeded with %zux%zu\n",
              full_cols, full_rows);
      std::abort();
    }
  }

  return 0;
}

#include "travis.cc"