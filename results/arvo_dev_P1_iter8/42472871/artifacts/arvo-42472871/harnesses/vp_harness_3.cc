#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"
#include "travis.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

// H4: drive the fuzz-controlled bytes as a glob pattern through the
// delegate-list query path (GetDelegateInfoList -> GlobExpression).
static void probeDelegateList(const char *pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  if (exception == (MagickCore::ExceptionInfo *) NULL)
    return;
  size_t number_delegates = 0;
  const MagickCore::DelegateInfo **list =
    MagickCore::GetDelegateInfoList(pattern, &number_delegates, exception);
  if (list != (const MagickCore::DelegateInfo **) NULL)
    {
      // Entries are owned by the delegate cache; only the array is ours.
      MagickCore::RelinquishMagickMemory((void *) list);
    }
  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // NUL-terminated copy of the raw bytes: the fuzzer owns the whole pattern,
  // including '[' / ']' / '-' / '\\' and invalid multibyte strides.
  char *pattern = (char *) malloc(Size + 1);
  if (pattern == NULL)
    return 0;
  memcpy(pattern, Data, Size);
  pattern[Size] = '\0';

  try {
    // New route first: delegate list glob over the raw pattern.
    probeDelegateList(pattern);

    // Also probe the bracket-expression portion alone (from the first '['),
    // so the parser sees the pattern starting inside the bracket dialect.
    const char *bracket = strchr(pattern, '[');
    if (bracket != NULL && bracket != pattern)
      probeDelegateList(bracket);
  }
  catch (...) {
    free(pattern);
    return 0;
  }
  free(pattern);

  // Anchor: same bytes-to-API mapping as the reference LABEL harness.
  try {
    Magick::Image image;
    image.read("label:" + fileName);
  }
  catch (...) {
    return 0;
  }
  return 0;
}