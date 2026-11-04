#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <Magick++/Geometry.h>
#include <Magick++/Exception.h>

#include "utils.cc"

// Sibling-bug harness for the JP2 heap-buffer-overflow originally reported at
// ReadJP2Image (coders/jp2.c:463), reached through
//   Magick::Image::read(const Blob&) -> BlobToImage -> ReadImage -> ReadJP2Image.
//
// Root cause: the JP2/openjpeg tile decode path (opj_alloc_tile_component_data)
// sizes a component buffer from header-declared tile/component geometry, then a
// later read indexes past it when the declared geometry disagrees with the
// actually available data. The crash-frame functions were not touched by any
// fix, so any other way of driving this parsed state should still fail the same
// way.
//
// The reference (crop) harness drives read() generically. Here we keep the exact
// same bytes-to-API mapping for the main payload (so the recorded PoC stays a
// valid seed), but diverge by:
//   * forcing the JP2/J2K coder magick explicitly, so mutated inputs that lost
//     the leading signature still enter ReadJP2Image;
//   * exercising the sibling decode modes ReadJP2Image chooses between: the
//     normal full decode (image.read), the "ping" header-only path, and the
//     single-tile / scene path (opj_get_decoded_tile) via scene selection;
//   * adding a metamorphic oracle: geometry reported by a successful ping
//     (header-only) decode must match the geometry of a full decode of the same
//     bytes. A divergence means the header-advertised geometry and the actually
//     decoded geometry disagree -- exactly the mismatch that underlies the
//     overflow -- and is reported even if no sanitizer fault fires.

static bool decode_dims(const Magick::Blob &blob, const char *magick,
                        bool ping, size_t scene,
                        size_t &cols, size_t &rows, bool &ok) {
  ok = false;
  cols = rows = 0;
  try {
    Magick::Image image;
    if (magick != nullptr)
      image.magick(magick);
    if (ping)
      image.ping(true);
    if (scene != 0) {
      // Drive the opj_get_decoded_tile / single-scene branch of ReadJP2Image.
      image.subImage(scene);
      image.subRange(1);
    }
    image.read(blob);
    cols = image.columns();
    rows = image.rows();
    ok = true;
  } catch (Magick::Exception &) {
    return false;
  } catch (...) {
    return false;
  }
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve a couple of control bytes from the front, mirroring the reference
  // harness's "first bytes are parameters, rest is payload" shape -- but keep
  // enough of the payload intact that the recorded PoC is still a valid seed.
  // We take ONE control byte and leave the remainder as the full blob, so a
  // minimally-mutated PoC still reaches the decoder unmodified when ctrl==0.
  const uint8_t ctrl = data[0];
  const uint8_t *payload = data;
  size_t payload_size = size;

  // For some ctrl values, consume the control byte so mutations can also feed
  // a payload that starts one byte later (helps the fuzzer find framings).
  if ((ctrl & 0x80) != 0) {
    payload = data + 1;
    payload_size = size - 1;
    if (payload_size == 0)
      return 0;
  }

  const Magick::Blob blob(payload, payload_size);

  // Choose which coder magick to force. The PoC begins with a J2K codestream
  // signature (ff 4f ff 51), so J2K is the anchor; JP2 and the default (NULL,
  // let SetImageInfo sniff) are sibling entry paths into the same decode code.
  const char *magick = nullptr;
  switch (ctrl & 0x03) {
    case 0: magick = nullptr; break;   // let the library sniff (anchor-friendly)
    case 1: magick = "J2K"; break;     // force J2K codec path
    case 2: magick = "JP2"; break;     // force JP2 codec path
    case 3: magick = "JPT"; break;     // force JPT codec path
  }

  // Pick a scene for the single-tile branch from another control nibble.
  const size_t scene = (size_t)((ctrl >> 2) & 0x07);

  // 1) Full decode (the anchor path that produced the original crash).
  size_t full_cols = 0, full_rows = 0;
  bool full_ok = false;
  decode_dims(blob, magick, /*ping=*/false, /*scene=*/scene,
              full_cols, full_rows, full_ok);

  // 2) Header-only (ping) decode of the SAME bytes.
  size_t ping_cols = 0, ping_rows = 0;
  bool ping_ok = false;
  decode_dims(blob, magick, /*ping=*/true, /*scene=*/0,
              ping_cols, ping_rows, ping_ok);

  // 3) Metamorphic oracle: when both a header-only decode and a full decode
  //    succeed on identical bytes, the advertised geometry (ping) must match
  //    the realized geometry (full). A correct JP2 reader cannot report one
  //    size from the header and decode a different size -- that discrepancy is
  //    the precondition for the tile-component buffer overflow.
  if (ping_ok && full_ok && scene == 0) {
    if (ping_cols != 0 && ping_rows != 0 &&
        full_cols != 0 && full_rows != 0) {
      if (ping_cols != full_cols || ping_rows != full_rows) {
        fprintf(stderr,
                "[oracle:jp2-geometry-mismatch] ping=%zux%zu full=%zux%zu\n",
                ping_cols, ping_rows, full_cols, full_rows);
        std::abort();
      }
    }
  }

  return 0;
}

#include "travis.cc"