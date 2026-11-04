#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Route H6: drive the JP2/J2K coder through MagickCore::BlobToImage directly,
// letting SetImageInfo auto-detect the codestream type from the blob magbytes.
// This is a distinct public route from the reference harness (which uses
// Magick::Image::read). We build the J2K container (SOC 0xFF4F + SIZ 0xFF51)
// in the harness so the fuzzer starts inside the right dialect, and splice the
// fuzz bytes into the SIZ dimension/component fields that control the trusted
// tile-component allocation sizing.

#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static bool initialized = false;
  if (!initialized) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = true;
  }

  // We need enough bytes to carve a few controlling fields.
  if (size < 16)
    return 0;

  // Build a raw J2K codestream scaffold whose SIZ fields are carved from the
  // fuzz input so the fuzzer can drive the trusted dimensions directly, and
  // append the remaining fuzz bytes as additional codestream data (markers,
  // tile parts, etc.) so mutation can explore COD/COC/SOT paths too.
  //
  // SIZ marker layout (big-endian):
  //   FF 51              SOC-following SIZ marker
  //   Lsiz  (2)          marker length
  //   Rsiz  (2)          capabilities
  //   Xsiz  (4)          image width
  //   Ysiz  (4)          image height
  //   XOsiz (4)          image offset x
  //   YOsiz (4)          image offset y
  //   XTsiz (4)          tile width
  //   YTsiz (4)          tile height
  //   XTOsiz(4)          tile offset x
  //   YTOsiz(4)          tile offset y
  //   Csiz  (2)          num components
  //   per-comp: Ssiz(1) XRsiz(1) YRsiz(1)
  //
  // Carve the dimension words from the fuzz bytes (no clamping): these are the
  // values whose mismatch with the later-read tile-component region is the
  // root cause.

  auto be32 = [](unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v);
  };
  auto be16 = [](unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)(v);
  };

  auto rd32 = [&](size_t off) -> uint32_t {
    return ((uint32_t)data[off] << 24) | ((uint32_t)data[off + 1] << 16) |
           ((uint32_t)data[off + 2] << 8) | ((uint32_t)data[off + 3]);
  };

  // One component.
  const uint16_t Csiz = 1;
  const size_t siz_payload = 2 /*Rsiz*/ + 4 * 8 /*X/Y/XO/YO/XT/YT/XTO/YTO*/ +
                             2 /*Csiz*/ + 3 * Csiz /*comp*/;
  const size_t siz_len = siz_payload + 2 /*Lsiz field*/;

  // Carve controlling fields (give the fuzzer the whole range).
  uint32_t Xsiz = rd32(0);
  uint32_t Ysiz = rd32(4);
  uint32_t XTsiz = rd32(8);
  uint32_t YTsiz = rd32(12);
  unsigned char Ssiz = data[size - 1];

  // Assemble the codestream header.
  size_t head_cap = 2 /*SOC*/ + 2 /*SIZ marker*/ + siz_len;
  unsigned char *head = (unsigned char *) malloc(head_cap);
  if (head == NULL)
    return 0;

  size_t o = 0;
  // SOC
  head[o++] = 0xFF;
  head[o++] = 0x4F;
  // SIZ marker
  head[o++] = 0xFF;
  head[o++] = 0x51;
  be16(&head[o], (uint16_t) siz_len);
  o += 2;
  be16(&head[o], 0);
  o += 2; // Rsiz
  be32(&head[o], Xsiz);
  o += 4;
  be32(&head[o], Ysiz);
  o += 4;
  be32(&head[o], 0);
  o += 4; // XOsiz
  be32(&head[o], 0);
  o += 4; // YOsiz
  be32(&head[o], XTsiz);
  o += 4;
  be32(&head[o], YTsiz);
  o += 4;
  be32(&head[o], 0);
  o += 4; // XTOsiz
  be32(&head[o], 0);
  o += 4; // YTOsiz
  be16(&head[o], Csiz);
  o += 2;
  // component
  head[o++] = Ssiz;  // Ssiz (sign + precision-1)
  head[o++] = 0x01;  // XRsiz
  head[o++] = 0x01;  // YRsiz

  // The trailing fuzz bytes become the rest of the codestream (COD/COC/SOT/
  // tile data etc.), letting mutation drive the decode machinery further.
  size_t tail_len = size;
  size_t total = o + tail_len;
  unsigned char *blob = (unsigned char *) malloc(total ? total : 1);
  if (blob == NULL) {
    free(head);
    return 0;
  }
  memcpy(blob, head, o);
  memcpy(blob + o, data, tail_len);
  free(head);

  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();
  // Leave magick empty so SetImageInfo auto-detects J2K from the FF 4F magic.
  *image_info->magick = '\0';

  Image *image = BlobToImage(image_info, blob, total, exception);
  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);
  free(blob);
  return 0;
}