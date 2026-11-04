#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore listing API (GetLocaleInfoList) for the sibling route.
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

// H5 exploration: drive the same fuzz bytes, as a NUL-terminated pattern,
// through GetLocaleInfoList -> GlobExpression (the same unbounded bracket
// parser that faults in the PoC), a listing entry point no accepted harness
// exercises. Done BEFORE the anchored LABEL read so that on the fixed build
// the whole harness runs and the fuzzer can explore this route.
static void exploreLocaleList(const uint8_t *data, size_t size)
{
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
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
  if (Size > MagickPathExtent)
    return 0;

  // NEW ROUTE: feed the same bytes into the locale-list GlobExpression path.
  try {
    exploreLocaleList(Data, Size);
  }
  catch (...) {
  }

  // ANCHOR: reproduce the PoC's byte-to-API mapping exactly.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"