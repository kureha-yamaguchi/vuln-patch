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

// Route into GlobExpression through the configure-list API, using the
// fuzzed text as the glob pattern. Returns number of matches.
static size_t globConfigure(const char *pattern)
{
  size_t number = 0;
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern, &number, exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) list);
  else
    number = 0;
  exception = MagickCore::DestroyExceptionInfo(exception);
  return number;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(Data), Size);
  if (validateFileName(fileName) == false)
    return 0;

  // 1) New route: the whole input as a glob pattern for configure info.
  const char *whole = fileName.c_str();
  size_t all = globConfigure("*");
  size_t n_whole = globConfigure(whole);
  if (n_whole > all) {
    fprintf(stderr, "[oracle:glob-subset] pattern matched %zu > '*' %zu\n",
            n_whole, all);
    std::abort();
  }

  // 2) Mirror what InterpretImageProperties does for "%[*pattern]" and
  //    "%[pattern]": extract each bracketed key and glob with it.
  size_t pos = 0;
  while ((pos = fileName.find("%[", pos)) != std::string::npos) {
    size_t start = pos + 2;
    size_t end = fileName.find(']', start);
    if (end == std::string::npos)
      break;
    std::string key = fileName.substr(start, end - start);
    size_t n = globConfigure(key.c_str());
    if (n > all) {
      fprintf(stderr, "[oracle:glob-subset] key matched %zu > '*' %zu\n",
              n, all);
      std::abort();
    }
    // Also glob with the bracketed form (exercises the scene-detection
    // branch of GlobExpression which runs SetImageInfo on the pattern).
    std::string bracketed = std::string("x") + fileName.substr(pos + 1, end - pos);
    (void) globConfigure(bracketed.c_str());
    pos = end + 1;
  }

  // 3) Anchor: same bytes-to-API mapping as the reference harness.
  Magick::Image image;
  try {
    image.read(std::string("label:") + fileName);
  }
  catch (Magick::Exception &e) {
  }
  return 0;
}

#include "travis.cc"