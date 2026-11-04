#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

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

// New route into GlobExpression: the configure / magick registry list APIs
// glob their entry names against a caller-supplied pattern. Drive the very
// same fuzzed bytes (unchanged) as the glob pattern.
static void probeConfigureGlob(const std::string &pattern)
{
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  size_t number_options = 0;
  const MagickCore::ConfigureInfo **infos =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (infos != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) infos);

  size_t number_names = 0;
  char **names = MagickCore::GetConfigureList(pattern.c_str(), &number_names,
    exception);
  if (names != (char **) NULL)
    {
      for (size_t i = 0; i < number_names; i++)
        if (names[i] != (char *) NULL)
          names[i] = MagickCore::DestroyString(names[i]);
      MagickCore::RelinquishMagickMemory(names);
    }

  // Metamorphic relation: both list APIs filter the same registry with the
  // same glob pattern, so they must agree on the number of matches.
  if ((infos != (const MagickCore::ConfigureInfo **) NULL) &&
      (names != (char **) NULL) && (number_options != number_names))
    {
      fprintf(stderr,
        "[oracle:configure-glob-count] GetConfigureInfoList=%zu "
        "GetConfigureList=%zu\n", number_options, number_names);
      std::abort();
    }

  exception = MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // Same bytes, new route: registry glob matching (case-sensitive mode).
  // Strip at first NUL as the C APIs would see it.
  std::string pattern(fileName.c_str());
  if (!pattern.empty())
    probeConfigureGlob(pattern);

  // Anchor: identical bytes-to-API mapping as the reference label harness.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"