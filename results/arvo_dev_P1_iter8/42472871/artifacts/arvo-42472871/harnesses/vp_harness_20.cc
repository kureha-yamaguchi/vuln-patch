#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in MagickCore symbols for the sibling-site exploration (H5).
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

// Explore sibling site H5: GetLocaleInfoList feeds a caller-supplied pattern
// straight into GlobExpression, the same unbounded bracket parser named in the
// crash. Drive the fuzz bytes (as a NUL-terminated pattern) through it.
static void exploreLocaleList(const uint8_t *data, size_t size)
{
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();
  size_t number_messages = 0;
  const LocaleInfo **messages =
    GetLocaleInfoList(pattern, &number_messages, exception);
  if (messages != (const LocaleInfo **) NULL)
    messages = (const LocaleInfo **) RelinquishMagickMemory((void *) messages);
  exception = DestroyExceptionInfo(exception);

  free(pattern);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // NEW ROUTE (H5): run the sibling GlobExpression caller on the same bytes
  // first, so on the fixed build the fuzzer explores this path too.
  if (Size <= MagickPathExtent) {
    try {
      exploreLocaleList(Data, Size);
    }
    catch (...) {
    }
  }

  // ANCHOR: identical byte-to-API mapping as the reference harness.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"