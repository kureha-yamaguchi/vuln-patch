#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != -1)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep PoC anchor mapping: pass (data, size) to the LABEL coder as a
  // NUL-terminated filename string the way the reference harness does.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern from the fuzz bytes; the fuzzer owns these
  // bytes and we give it the full range (no clamping).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE (H5): drive the same fuzz bytes through the locale-list query
  // path, which feeds the pattern straight into GlobExpression's unbounded
  // bracket parser, before taking the anchored LABEL-coder route.
  ExceptionInfo *exception = AcquireExceptionInfo();
  size_t number_messages = 0;
  const LocaleInfo **messages =
    GetLocaleInfoList(pattern, &number_messages, exception);
  if (messages != (const LocaleInfo **) NULL)
    messages = (const LocaleInfo **) RelinquishMagickMemory((void *) messages);
  exception = DestroyExceptionInfo(exception);

  free(pattern);

  // Anchor: the recorded PoC still reaches the original site through here.
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}

#include "travis.cc"