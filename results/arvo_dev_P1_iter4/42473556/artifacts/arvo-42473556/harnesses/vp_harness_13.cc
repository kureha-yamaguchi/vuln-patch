#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Reach the MagickCore C API directly for the ReadInlineImage route.
#include <MagickCore/MagickCore.h>

#include "utils.cc"

static const char kBase64Tab[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

// Minimal base64 encoder: the inline/data-URI route feeds the encoded text to
// ReadInlineImage, which base64-decodes it back into the raw J2K codestream.
static char *Base64Encode(const uint8_t *in, size_t len, size_t *out_len) {
  size_t olen = 4 * ((len + 2) / 3);
  char *out = (char *) malloc(olen + 1);
  if (out == NULL)
    return NULL;
  size_t o = 0;
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t n = (uint32_t) in[i] << 16 | (uint32_t) in[i + 1] << 8 |
                 (uint32_t) in[i + 2];
    out[o++] = kBase64Tab[(n >> 18) & 0x3f];
    out[o++] = kBase64Tab[(n >> 12) & 0x3f];
    out[o++] = kBase64Tab[(n >> 6) & 0x3f];
    out[o++] = kBase64Tab[n & 0x3f];
    i += 3;
  }
  size_t rem = len - i;
  if (rem == 1) {
    uint32_t n = (uint32_t) in[i] << 16;
    out[o++] = kBase64Tab[(n >> 18) & 0x3f];
    out[o++] = kBase64Tab[(n >> 12) & 0x3f];
    out[o++] = '=';
    out[o++] = '=';
  } else if (rem == 2) {
    uint32_t n = (uint32_t) in[i] << 16 | (uint32_t) in[i + 1] << 8;
    out[o++] = kBase64Tab[(n >> 18) & 0x3f];
    out[o++] = kBase64Tab[(n >> 12) & 0x3f];
    out[o++] = kBase64Tab[(n >> 6) & 0x3f];
    out[o++] = '=';
  }
  out[o] = '\0';
  if (out_len)
    *out_len = o;
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // The fuzzer owns the whole (data,size) buffer: treat it directly as the raw
  // J2K codestream payload (same bytes-to-API mapping as the reference harness
  // modulo the 4-byte width/height prefix it carved; here the entire input is
  // the codestream so the seed PoC's SOC+SIZ markers land unmodified).
  size_t b64_len = 0;
  char *b64 = Base64Encode(data, size, &b64_len);
  if (b64 == NULL)
    return 0;

  // Fixed data-URI scaffold that makes ReadInlineImage take the base64 branch
  // and route to the JP2 coder. The ";base64," token plus the "data:" prefix
  // are what ReadInlineImage keys on; the media type hints the jp2 decoder.
  static const char kPrefix[] = "data:image/jp2;base64,";
  const size_t prefix_len = sizeof(kPrefix) - 1;

  char *content = (char *) malloc(prefix_len + b64_len + 1);
  if (content == NULL) {
    free(b64);
    return 0;
  }
  memcpy(content, kPrefix, prefix_len);
  memcpy(content + prefix_len, b64, b64_len);
  content[prefix_len + b64_len] = '\0';
  free(b64);

  // Initialise the library once.
  static bool initialized = false;
  if (!initialized) {
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = true;
  }

  ImageInfo *image_info = AcquireImageInfo();
  ExceptionInfo *exception = AcquireExceptionInfo();

  // THE NEW ROUTE: ReadInlineImage base64-decodes the content and hands the
  // decoded J2K codestream to BlobToImage -> ReadImage -> ReadJP2Image, the
  // same unvalidated-dimension tile allocation as the recorded crash, but
  // entered through the inline/data-URI parsing path no accepted harness uses.
  Image *image = ReadInlineImage(image_info, content, exception);

  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  exception = DestroyExceptionInfo(exception);
  image_info = DestroyImageInfo(image_info);
  free(content);

  return 0;
}

#include "travis.cc"