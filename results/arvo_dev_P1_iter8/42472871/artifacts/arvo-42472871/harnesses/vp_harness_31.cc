#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore the sibling GlobExpression caller: GetLocaleInfoList.
// We drive the same fuzz bytes into the locale-list query path (H5) BEFORE
// the anchored LABEL read, so on a fixed build the new route is explored,
// and on the vulnerable build the anchored read still reproduces the PoC.
static void exploreLocaleList(const uint8_t *data, size_t size)
{
  // Build a NUL-terminated pattern from the raw fuzz bytes.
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

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // New route first: drive the fuzz bytes through the locale-list query path,
  // which calls GlobExpression with a caller-supplied pattern (sibling H5).
  try {
    exploreLocaleList(Data, Size);
  }
  catch (...) {
  }

  // Anchor: reproduce the reference harness's exact byte-to-API mapping so the
  // recorded PoC still reaches GlobExpression via the LABEL coder.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"