#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: GetLocaleInfoList(pattern, &n, exception) with fuzz bytes as the
// glob pattern, driving the same unbounded bracket parser in GlobExpression.
static void exploreLocaleInfoList(const uint8_t *data, size_t size)
{
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return;
  if (size > 0)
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
  // New route first: drive the same fuzz bytes as a glob pattern through the
  // locale-list query path (H5), exercising GlobExpression's bracket parser
  // before the anchored LABEL-coder path.
  try {
    exploreLocaleInfoList(Data, Size);
  } catch (...) {
    // GetLocaleInfoList is a C API, but keep the harness robust.
  }

  // Anchor: reproduce the recorded PoC exactly the way the reference harness
  // does (label:<fileName>, bytes copied verbatim, no re-encoding).
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"