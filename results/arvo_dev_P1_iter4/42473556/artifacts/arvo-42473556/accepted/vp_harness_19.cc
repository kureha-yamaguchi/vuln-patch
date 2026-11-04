#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include <MagickWand/MagickWand.h>

#include "utils.cc"

// Route H: drive the J2K codestream into ReadJP2Image through the
// MagickWand C API (MagickReadImageBlob / MagickSetFormat), a public
// entry point that no accepted harness exercises. This reaches the same
// BlobToImage -> ReadImage -> ReadJP2Image chain through a distinct
// outer caller (MagickWand image stack) and with the format forced,
// testing whether the dimension-trust bug is reachable via that path.

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_init) {
    MagickCore::MagickWandGenesis();
    g_init = true;
  }

  // Minimum we need: a couple of bytes to carve a format selector plus
  // scaffold for the J2K SIZ header.
  if (size < 8)
    return 0;

  // Carve a selector byte that decides whether we hand the wand a raw
  // J2K codestream or a JP2 container tag; both routes land in
  // ReadJP2Image via the module table, but through different codec
  // selection branches (IsJ2K true vs false).
  const uint8_t selector = data[0];

  // Build a scaffolded J2K codestream in the harness so the fuzzer
  // starts inside the right dialect. Fixed SOC (ff 4f) + SIZ marker
  // (ff 51) header, with the dimension / component fields spliced from
  // the fuzz bytes WITHOUT clamping, so the fuzzer owns Xsiz/Ysiz/
  // XTsiz/YTsiz/components and can drive mismatched sizes.
  //
  // SIZ layout (after ff 51):
  //   Lsiz(2) Rsiz(2) Xsiz(4) Ysiz(4) XOsiz(4) YOsiz(4)
  //   XTsiz(4) YTsiz(4) XTOsiz(4) YTOsiz(4) Csiz(2)
  //   then per component: Ssiz(1) XRsiz(1) YRsiz(1)
  //
  // We keep it minimal (1 component) and let the remaining fuzz bytes
  // (COD/SOT/tile data) be appended verbatim.

  const uint8_t *p = data + 1;
  size_t plen = size - 1;

  // We want 38 bytes of SIZ payload fields to pull from the fuzzer.
  unsigned char hdr[4 + 2 + 38];
  size_t hpos = 0;
  hdr[hpos++] = 0xff; hdr[hpos++] = 0x4f;   // SOC
  hdr[hpos++] = 0xff; hdr[hpos++] = 0x51;   // SIZ

  // Lsiz = 38 + 2 (marker length includes itself) = but store a
  // plausible length; let the fuzzer poke the rest. We fill 40 bytes
  // of SIZ body (Lsiz..component descriptors) from fuzz input.
  size_t body = 40;
  for (size_t i = 0; i < body; i++) {
    hdr[hpos++] = (i < plen) ? p[i] : 0x20;
    if (hpos >= sizeof(hdr)) break;
  }

  // Assemble final buffer: scaffolded header + remaining fuzz payload
  // appended so COD/SOT/tile markers are fuzzer-controlled.
  size_t tail_off = (plen > body) ? body : plen;
  size_t tail_len = (plen > tail_off) ? (plen - tail_off) : 0;

  size_t total = sizeof(hdr) + tail_len;
  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == (unsigned char *)NULL)
    return 0;
  memcpy(buf, hdr, sizeof(hdr));
  if (tail_len > 0)
    memcpy(buf + sizeof(hdr), p + tail_off, tail_len);

  // NEW ROUTE: MagickWand public C API.
  MagickCore::MagickWand *wand = MagickCore::NewMagickWand();
  if (wand != (MagickCore::MagickWand *)NULL) {
    // Force the format so SetImageInfo routes to the JP2 coder even for
    // inputs the auto-detector would reject; alternate J2K vs JP2 tag.
    if (selector & 0x01)
      MagickCore::MagickSetFormat(wand, "J2K");
    else
      MagickCore::MagickSetFormat(wand, "JP2");

    // Drive the scaffolded codestream through MagickReadImageBlob ->
    // BlobToImage -> ReadImage -> ReadJP2Image.
    MagickCore::MagickReadImageBlob(wand, (const void *)buf, total);

    MagickCore::DestroyMagickWand(wand);
  }

  free(buf);
  return 0;
}

#include "travis.cc"