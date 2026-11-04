#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H5 route: drive the fuzzer-supplied bracket payload through
// Magick::Image::read() for several *different* text-generating coders,
// so the coder prefix is chosen by the fuzzer rather than hard-wired to
// "label".  Each coder ultimately funnels image_info->filename into
// InterpretImageProperties -> GlobExpression, where the unchecked
// multibyte bracket walk over-reads.  This opens a route no accepted
// harness takes (they anchor on "label" only) and exercises
// Magick::Image::read / ReadImage via alternate coder entry points.

static const char *kCoders[] = {
  "label",
  "caption",
  "text",
  "pango",
  "xc",
};
static const size_t kNumCoders = sizeof(kCoders) / sizeof(kCoders[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  // Keep the reference harness's upper bound so Magick++ bounds checks
  // mirror the original target.
  if (size > MagickPathExtent)
    return 0;

  // Carve the coder selector from the first byte; the remainder is the
  // bracket payload spliced in verbatim (same bytes-to-API mapping as the
  // reference harness: raw bytes become the filename string, no re-encode).
  const uint8_t selector = data[0];
  const char *coder = kCoders[selector % kNumCoders];

  const uint8_t *payload = data + 1;
  size_t payloadSize = size - 1;

  std::string fileName(reinterpret_cast<const char *>(payload), payloadSize);

  // Build the imageSpec the same way fuzzEncoderWithStringFilename does,
  // but with a fuzzer-selected coder so the same malformed-bracket field
  // reaches GlobExpression through different coder read paths.
  std::string imageSpec = std::string(coder) + ":" + fileName;

  Magick::Image image;
  try {
    image.read(imageSpec);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}

#include "travis.cc"