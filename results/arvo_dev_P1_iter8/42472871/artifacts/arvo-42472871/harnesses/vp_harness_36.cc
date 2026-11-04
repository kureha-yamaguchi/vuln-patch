#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: feed the same fuzz bytes (as a NUL-terminated pattern) into
// GetLocaleInfoList, a sibling GlobExpression caller, BEFORE the anchored
// LABEL-coder read that reproduces the known crash. On the fixed build the
// LABEL path no longer crashes, so this new route gets fuzzed from here.
static void exploreLocaleInfoList(const uint8_t *data, size_t size)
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

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // New route first: drive the same bytes into the sibling GlobExpression
  // caller (locale-list query path) before re-entering the anchored path.
  try {
    exploreLocaleInfoList(Data, Size);
  }
  catch (...) {
  }

  // Anchor: identical byte-to-API mapping as the reference harness so the
  // recorded PoC still reaches GlobExpression via the LABEL coder.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"