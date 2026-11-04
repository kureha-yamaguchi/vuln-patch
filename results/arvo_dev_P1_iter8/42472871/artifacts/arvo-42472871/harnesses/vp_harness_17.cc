#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Bring the MagickCore C API into scope for the exploration route (H5).
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

// H5 exploration route: drive the fuzzed bytes, as a NUL-terminated pattern,
// through GetLocaleInfoList -> GlobExpression (the same unbounded bracket
// parser that faults in the PoC), a public listing entry point no accepted
// harness calls. This runs BEFORE the anchored Image::read so that on a fixed
// build the whole harness explores this new route.
static void exploreLocaleList(const uint8_t *data, size_t size)
{
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_messages = 0;
  const MagickCore::LocaleInfo **messages =
    MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
  if (messages != (const MagickCore::LocaleInfo **) NULL)
    messages = (const MagickCore::LocaleInfo **)
      MagickCore::RelinquishMagickMemory((void *) messages);
  exception = MagickCore::DestroyExceptionInfo(exception);

  free(pattern);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // New route first: same bytes, different public entry point into
  // GlobExpression's bracket parser (H5 / GetLocaleInfoList).
  try {
    exploreLocaleList(Data, Size);
  }
  catch (...) {
  }

  // Anchor: keep the reference harness's exact byte-to-API mapping so the
  // recorded PoC still drives the LABEL coder -> InterpretImageProperties ->
  // GlobExpression path unchanged.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"