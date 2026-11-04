#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// Reach the MagickCore public API (ReadInlineImage, AcquireImageInfo, ...)
#include <MagickCore/MagickCore.h>

#include "utils.cc"

// Base64 alphabet for building a data: URI payload.
static const char b64_table[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string base64_encode(const uint8_t *data, size_t size) {
  std::string out;
  out.reserve(((size + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= size) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
    out.push_back(b64_table[(n >> 18) & 0x3F]);
    out.push_back(b64_table[(n >> 12) & 0x3F]);
    out.push_back(b64_table[(n >> 6) & 0x3F]);
    out.push_back(b64_table[n & 0x3F]);
    i += 3;
  }
  size_t rem = size - i;
  if (rem == 1) {
    uint32_t n = data[i] << 16;
    out.push_back(b64_table[(n >> 18) & 0x3F]);
    out.push_back(b64_table[(n >> 12) & 0x3F]);
    out.push_back('=');
    out.push_back('=');
  } else if (rem == 2) {
    uint32_t n = (data[i] << 16) | (data[i + 1] << 8);
    out.push_back(b64_table[(n >> 18) & 0x3F]);
    out.push_back(b64_table[(n >> 12) & 0x3F]);
    out.push_back(b64_table[(n >> 6) & 0x3F]);
    out.push_back('=');
  }
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise ImageMagick once.
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  if (size == 0)
    return 0;

  // The fuzz bytes ARE the raw J2K/JP2 codestream (same bytes-to-API mapping
  // as the reference harness: no length prefix, no re-encoding). We wrap them
  // in a data: URI so that ReadInlineImage base64-decodes them and hands the
  // decoded codestream to BlobToImage -> ReadImage -> ReadJP2Image.
  //
  // We deliberately do NOT clamp or sanitise the codestream dimension fields;
  // libFuzzer mutates the whole payload, exercising the trusted-dimension
  // allocate-then-read path through the inline-image route (H7).
  std::string b64 = base64_encode(data, size);

  // Build the inline content string. ReadInlineImage parses a data: URI of
  // the form "data:<mediatype>;base64,<data>". Choose jp2 so the JP2 coder
  // is selected after decoding.
  std::string content = "data:image/jp2;base64,";
  content += b64;

  MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  MagickCore::Image *image =
      MagickCore::ReadInlineImage(image_info, content.c_str(), exception);

  if (image != (MagickCore::Image *) NULL)
    image = MagickCore::DestroyImageList(image);

  exception = MagickCore::DestroyExceptionInfo(exception);
  image_info = MagickCore::DestroyImageInfo(image_info);

  return 0;
}

#include "travis.cc"