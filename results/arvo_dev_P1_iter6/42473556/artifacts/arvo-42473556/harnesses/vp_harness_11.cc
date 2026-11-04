#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// MagickWand C API is available in this project's OSS-Fuzz build.
#include <MagickWand/MagickWand.h>

#include "utils.cc"

// One-time library init.
static void ensure_init() {
  static bool initialized = false;
  if (!initialized) {
    MagickWandGenesis();
    initialized = true;
  }
}

// Append a 16-bit big-endian value to a byte buffer.
static void put16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)((v >> 8) & 0xff);
  p[1] = (unsigned char)(v & 0xff);
}
static void put32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)((v >> 24) & 0xff);
  p[1] = (unsigned char)((v >> 16) & 0xff);
  p[2] = (unsigned char)((v >> 8) & 0xff);
  p[3] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few controlling bytes plus some tail payload.
  if (size < 16)
    return 0;

  ensure_init();

  // ---------------------------------------------------------------
  // Carve the controlling SIZ fields explicitly from the fuzz bytes.
  // These feed the (unchecked) tile-component allocation extent.
  // We hand libFuzzer the whole numeric range for each field - NO clamp.
  // ---------------------------------------------------------------
  uint32_t Xsiz  = (uint32_t)data[0] << 8  | (uint32_t)data[1];        // image width
  uint32_t Ysiz  = (uint32_t)data[2] << 8  | (uint32_t)data[3];        // image height
  uint32_t XTsiz = (uint32_t)data[4] << 8  | (uint32_t)data[5];        // tile width
  uint32_t YTsiz = (uint32_t)data[6] << 8  | (uint32_t)data[7];        // tile height
  uint16_t Csiz  = (uint16_t)((data[8] << 8) | data[9]);               // component count
  uint8_t  prec  = data[10];                                           // precision/sign
  uint8_t  xrsiz = data[11];                                           // subsampling X
  uint8_t  yrsiz = data[12];                                           // subsampling Y

  // Build a minimal raw J2K codestream (dialect: ff 4f ff 51 ... ),
  // the same dialect as the recorded PoC, so the decoder enters the
  // J2K codec branch immediately.  We splice the carved SIZ fields in,
  // then append the remaining fuzz bytes verbatim as the trailing
  // codestream data (COD/SOT/tile-parts etc. come from the fuzzer).
  //
  // SIZ marker segment layout:
  //   SOC  : ff 4f
  //   SIZ  : ff 51 Lsiz(2) Rsiz(2) Xsiz(4) Ysiz(4) XOsiz(4) YOsiz(4)
  //          XTsiz(4) YTsiz(4) XTOsiz(4) YTOsiz(4) Csiz(2)
  //          [Ssiz(1) XRsiz(1) YRsiz(1)] * Csiz
  //
  // We only emit ONE component descriptor regardless of Csiz, so that
  // Csiz itself can take the whole fuzz range and create a mismatch
  // between declared component count and actual descriptors - precisely
  // the sort of header/extent inconsistency the root cause describes.

  size_t header_cap = 2 /*SOC*/ + 2 /*SIZ*/ + 2 /*Lsiz*/ + 2 /*Rsiz*/
                      + 4*10 /*Xsiz..YTOsiz*/ + 2 /*Csiz*/ + 3 /*one comp*/;
  size_t tail_len = size - 13;
  const uint8_t *tail = data + 13;

  size_t total = header_cap + tail_len;
  unsigned char *buf = (unsigned char *)malloc(total);
  if (buf == NULL)
    return 0;

  size_t o = 0;
  // SOC
  buf[o++] = 0xff; buf[o++] = 0x4f;
  // SIZ marker
  buf[o++] = 0xff; buf[o++] = 0x51;
  // Lsiz: length of SIZ segment body (marker already counted separately).
  // body = Lsiz(2)+Rsiz(2)+10*4+Csiz(2)+1*3 = 2+2+40+2+3 = 49
  put16(buf + o, 49); o += 2;
  // Rsiz capabilities
  put16(buf + o, 0); o += 2;
  // Xsiz, Ysiz  (attacker-controlled extent)
  put32(buf + o, Xsiz); o += 4;
  put32(buf + o, Ysiz); o += 4;
  // XOsiz, YOsiz
  put32(buf + o, 0); o += 4;
  put32(buf + o, 0); o += 4;
  // XTsiz, YTsiz (attacker-controlled tile extent)
  put32(buf + o, XTsiz); o += 4;
  put32(buf + o, YTsiz); o += 4;
  // XTOsiz, YTOsiz
  put32(buf + o, 0); o += 4;
  put32(buf + o, 0); o += 4;
  // Csiz (attacker-controlled component count, may mismatch descriptors)
  put16(buf + o, Csiz); o += 2;
  // One component descriptor: Ssiz (precision/sign), XRsiz, YRsiz
  buf[o++] = prec;
  buf[o++] = xrsiz;
  buf[o++] = yrsiz;

  // Append trailing fuzz bytes verbatim (COD/SOT/tile data etc.).
  if (tail_len > 0)
    memcpy(buf + o, tail, tail_len);
  o += tail_len;

  // ---------------------------------------------------------------
  // NEW ROUTE: drive the constructed codestream through the MagickWand
  // C API using a FILENAME-based read (MagickReadImage), not the blob
  // path.  This funnels through ReadImage reading a path - the same
  // dispatch GetImageCache uses - and reaches ReadJP2Image via the
  // path-based ReadImage branch, distinct from BlobToImage.
  //
  // We force the J2K coder by prefixing the filename with "J2K:".
  // ---------------------------------------------------------------

  // Write constructed codestream to a temp file.
  char tmpl[] = "/tmp/jp2cacheXXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0) {
    free(buf);
    return 0;
  }
  {
    size_t written = 0;
    while (written < o) {
      ssize_t w = write(fd, buf + written, o - written);
      if (w <= 0)
        break;
      written += (size_t)w;
    }
  }
  close(fd);
  free(buf);

  MagickWand *wand = NewMagickWand();
  if (wand != NULL) {
    // Force the J2K decoder regardless of file suffix.
    MagickSetFormat(wand, "J2K");

    // Expose the reduce-factor / quality-layers options to the fuzzer
    // via a couple of carved bytes, so cp_reduce / cp_layer scaling of
    // the (already attacker-controlled) dimensions is exercised too.
    char redstr[16];
    snprintf(redstr, sizeof(redstr), "%u", (unsigned)(data[13] & 0x0f));
    MagickSetImageArtifact(wand, "jp2:reduce-factor", redstr);
    char qlstr[16];
    snprintf(qlstr, sizeof(qlstr), "%u", (unsigned)(data[14] & 0x0f));
    MagickSetImageArtifact(wand, "jp2:quality-layers", qlstr);

    // Build "J2K:<path>" filename so ReadImage dispatches to the JP2
    // coder along the path-based route.
    char fname[64];
    snprintf(fname, sizeof(fname), "J2K:%s", tmpl);

    // FILENAME-based read -> ReadImage(path) -> ReadJP2Image.
    // This is the new project function (MagickReadImage) that no
    // accepted harness calls.
    MagickReadImage(wand, fname);

    DestroyMagickWand(wand);
  }

  // Clean up the temp file.
  unlink(tmpl);

  return 0;
}

#include "travis.cc"