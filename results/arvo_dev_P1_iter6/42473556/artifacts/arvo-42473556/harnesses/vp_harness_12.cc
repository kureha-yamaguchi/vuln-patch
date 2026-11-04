#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

// MagickWand C API (for GetImageCache-style path via wand/CLI entry)
#include <MagickWand/MagickWand.h>

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

// H8: GetImageCache route.
//
// GetImageCache (MagickWand/mogrify.c) is static and is driven by the
// mogrify/CLI path: it calls CopyMagickString(read_info->filename, path, ...)
// then ReadImage(read_info, ...). We cannot call the static helper directly,
// but we can exercise the SAME public route it uses: a filename-based read
// through the wand API, where the format prefix steers ReadImage to the JP2
// decoder. This reaches ReadImage -> ReadJP2Image via a path (file-backed,
// magick-prefixed) distinct from the BlobToImage route the other harnesses use.
//
// We build a raw J2K container header in-harness (SOC + SIZ marker) so the
// fuzzer starts inside the right dialect, and splice fuzz bytes into the SIZ
// dimension / tile / component fields that control the unchecked
// tile-component allocation. The rest of the fuzz bytes become the codestream
// body (tile headers / data) that libFuzzer mutates freely.

static void be16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)(v >> 8); p[1] = (unsigned char)v; }
static void be32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)(v >> 24); p[1] = (unsigned char)(v >> 16);
  p[2] = (unsigned char)(v >> 8);  p[3] = (unsigned char)v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    MagickWandGenesis();
    initialized = true;
  }

  // Need a handful of bytes to carve the controlling SIZ fields.
  if (size < 16)
    return 0;

  // Carve the attacker-controlled dimension / tile / component fields.
  // Give libFuzzer the full range (no clamping) so it can violate the
  // allocation-vs-extent assumption in tcd.c.
  uint32_t Xsiz  = (uint32_t)data[0]  | ((uint32_t)data[1]  << 8)  |
                   ((uint32_t)data[2]  << 16) | ((uint32_t)data[3]  << 24);
  uint32_t Ysiz  = (uint32_t)data[4]  | ((uint32_t)data[5]  << 8)  |
                   ((uint32_t)data[6]  << 16) | ((uint32_t)data[7]  << 24);
  uint32_t XTsiz = (uint32_t)data[8]  | ((uint32_t)data[9]  << 8)  |
                   ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);
  uint32_t YTsiz = (uint32_t)data[12] | ((uint32_t)data[13] << 8)  |
                   ((uint32_t)data[14] << 16) | ((uint32_t)data[15] << 24);
  uint16_t Csiz  = (uint16_t)(1 + (size >= 17 ? data[16] & 0x03 : 0)); // 1..4 components
  unsigned char ssiz = (size >= 18 ? data[17] : 0x07);                 // precision-1 | sign

  const uint8_t *body = data + 16;
  size_t body_len = size - 16;

  // Build: SOC (FF 4F) + SIZ marker.
  // SIZ layout: FF 51, Lsiz(2), Rsiz(2), Xsiz(4), Ysiz(4), XOsiz(4), YOsiz(4),
  //             XTsiz(4), YTsiz(4), XTOsiz(4), YTOsiz(4), Csiz(2),
  //             then per-component: Ssiz(1), XRsiz(1), YRsiz(1).
  if (Csiz == 0) Csiz = 1;
  if (Csiz > 4) Csiz = 4;
  size_t siz_payload = 38u + (size_t)Csiz * 3u; // from Rsiz..end of components
  uint16_t Lsiz = (uint16_t)siz_payload;

  size_t hdr_len = 2 /*SOC*/ + 2 /*marker*/ + siz_payload;
  size_t total = hdr_len + body_len;

  unsigned char *buf = (unsigned char *)malloc(total ? total : 1);
  if (!buf)
    return 0;

  size_t o = 0;
  buf[o++] = 0xFF; buf[o++] = 0x4F;       // SOC
  buf[o++] = 0xFF; buf[o++] = 0x51;       // SIZ marker
  be16(buf + o, Lsiz); o += 2;            // Lsiz
  be16(buf + o, 0);    o += 2;            // Rsiz
  be32(buf + o, Xsiz);  o += 4;
  be32(buf + o, Ysiz);  o += 4;
  be32(buf + o, 0);     o += 4;           // XOsiz
  be32(buf + o, 0);     o += 4;           // YOsiz
  be32(buf + o, XTsiz); o += 4;
  be32(buf + o, YTsiz); o += 4;
  be32(buf + o, 0);     o += 4;           // XTOsiz
  be32(buf + o, 0);     o += 4;           // YTOsiz
  be16(buf + o, Csiz);  o += 2;
  for (uint16_t c = 0; c < Csiz; ++c) {
    buf[o++] = ssiz;   // Ssiz (precision-1 | sign)
    buf[o++] = 0x01;   // XRsiz
    buf[o++] = 0x01;   // YRsiz
  }
  if (body_len)
    memcpy(buf + o, body, body_len);
  o += body_len;

  // Write to a temp file so we exercise the filename-based ReadImage route
  // (the GetImageCache dialect: CopyMagickString(filename, path) then
  // ReadImage), rather than the in-memory blob route used elsewhere.
  char tmpl[] = "/tmp/jp2cacheXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0) {
    free(buf);
    return 0;
  }
  size_t written = 0;
  while (written < o) {
    ssize_t w = write(fd, buf + written, o - written);
    if (w <= 0)
      break;
    written += (size_t)w;
  }
  close(fd);
  free(buf);
  if (written != o) {
    unlink(tmpl);
    return 0;
  }

  // Drive the wand/CLI read path: prefix the filename with the J2K format so
  // ReadImage dispatches to the JP2 decoder regardless of file extension,
  // mirroring how GetImageCache steers a path into ReadImage.
  MagickWand *wand = NewMagickWand();
  if (wand != (MagickWand *) NULL) {
    char path[512];
    snprintf(path, sizeof(path), "j2k:%s", tmpl);
    // Also allow fuzzer-influenced reduce-factor to vary the computed extent
    // vs the allocated buffer (cp_reduce path).
    if (size >= 19) {
      char rf[8];
      snprintf(rf, sizeof(rf), "%u", (unsigned)(data[18] & 0x0F));
      MagickSetImageArtifact(wand, "jp2:reduce-factor", rf);
    }
    MagickReadImage(wand, path);
    DestroyMagickWand(wand);
  }

  unlink(tmpl);
  return 0;
}