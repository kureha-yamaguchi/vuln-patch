#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

// H5: Drive the malformed-bracket pattern into GlobExpression via a
// fuzzer-SELECTED text-generating coder (label/caption/text/pango), through
// the real Magick::Image::read(std::string) public entry point rather than
// the generic fuzzEncoderWithStringFilename harness used for the original PoC.
//
// The reference harness pins the coder to "label:" and uses
// fuzzEncoderWithStringFilename. Here we take the first fuzz byte to pick the
// coder prefix and splice the remaining bytes verbatim into the filename, so
// the recorded PoC (a bracket payload) remains a valid seed while the fuzzer
// can steer the same malformed-bracket text into InterpretImageProperties ->
// GlobExpression through a DIFFERENT coder's ReadImage path.
//
// Byte-to-API mapping for the payload remains identical to the reference
// harness: raw bytes -> std::string -> appended after "<coder>:" -> read().

static const char *kCoders[] = { "label", "caption", "text", "pango" };

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialise the library once.
  static bool initialized = []{
    return true;
  }();
  (void)initialized;

  if (size < 1)
    return 0;

  // Allow a bit extra to make sure we do proper bounds checking in Magick++.
  if (size > MagickPathExtent)
    return 0;

  // Carve the coder selector from the first byte; the rest is the payload.
  const uint8_t selector = data[0];
  const uint8_t *payload = data + 1;
  size_t payloadSize = size - 1;

  const char *coder = kCoders[selector % (sizeof(kCoders) / sizeof(kCoders[0]))];

  // Build the filename payload verbatim from the fuzz bytes (no re-encoding),
  // so a bracket payload like "%[#]%[*\xf7...\x5d" survives intact.
  std::string fileName(reinterpret_cast<const char *>(payload), payloadSize);

  // Deny the signature that provokes a pathological timeout rather than a crash.
  if (fileName.find("%#") != std::string::npos)
    return 0;

  std::string imageSpec = std::string(coder) + ":" + fileName;

  Magick::Image image;
  try {
    // Public entry point: Magick::Image::read(const std::string&), which the
    // reference harness reaches only indirectly via fuzzEncoderWithStringFilename.
    image.read(imageSpec);
  }
  catch (Magick::Exception &) {
  }
  catch (std::exception &) {
  }

  return 0;
}