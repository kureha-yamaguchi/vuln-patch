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

// H7: delegate-resolution variant. The fuzz bytes (unchanged, same mapping as
// the label reference harness) are used as the glob pattern for the delegate
// lookup APIs, and as the filename behind an unknown coder prefix so that
// ReadImage falls into GetDelegateInfo(). The original label route is the
// final, anchored call.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

static void probeDelegateGlobs(const char *pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // GetDelegateInfoList -> GlobExpression(p->decode / p->encode, pattern, ...)
  size_t number_delegates = 0;
  const MagickCore::DelegateInfo **list =
      MagickCore::GetDelegateInfoList(pattern, &number_delegates, exception);
  if (list != (const MagickCore::DelegateInfo **) NULL)
    list = (const MagickCore::DelegateInfo **)
        MagickCore::RelinquishMagickMemory((void *) list);

  // GetDelegateList returns the matching names as strings.
  char **names = MagickCore::GetDelegateList(pattern, &number_delegates,
      exception);
  if (names != (char **) NULL)
    {
      for (size_t i = 0; i < number_delegates; i++)
        if (names[i] != (char *) NULL)
          names[i] = MagickCore::DestroyString(names[i]);
      names = (char **) MagickCore::RelinquishMagickMemory((void *) names);
    }

  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size > MagickPathExtent)
    return 0;

  static bool initialized = false;
  if (!initialized)
    {
      MagickCore::MagickCoreGenesis("fuzz", MagickCore::MagickFalse);
      initialized = true;
    }

  // Same bytes-to-string mapping as the reference label harness.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  if (!validateFileName(fileName))
    return 0;

  // NUL-terminated copy for the C delegate-list APIs (pattern argument).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE: drive the attacker-controlled bytes through delegate glob
  // matching (GetDelegateInfoList / GetDelegateList -> GlobExpression).
  probeDelegateGlobs(pattern);

  free(pattern);

  // NEW ROUTE: unknown coder prefix forces ReadImage -> GetDelegateInfo
  // delegate resolution over the fuzz-controlled name, then InterpretImage-
  // Properties on the filename, reaching the same unchecked bracket scan.
  try {
    Magick::Image image;
    image.read("fuzzunknowncoder:" + fileName);
  }
  catch (Magick::Exception &) {
  }

  // ANCHOR: the original label coder route, unchanged mapping, last so the
  // fixed build has already explored the new delegate route above.
  return fuzzEncoderWithStringFilename("label", data, size, validateFileName);
}