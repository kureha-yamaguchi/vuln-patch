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

// Number of magick formats matched by the universal pattern; computed once.
static size_t totalMagickFormats(void)
{
  static bool done = false;
  static size_t total = 0;
  if (!done) {
    done = true;
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t n = 0;
    const MagickCore::MagickInfo **list =
      MagickCore::GetMagickInfoList("*", &n, exception);
    if (list != (const MagickCore::MagickInfo **) NULL) {
      total = n;
      MagickCore::RelinquishMagickMemory((void *) list);
    }
    exception = MagickCore::DestroyExceptionInfo(exception);
  }
  return total;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Same bound as the reference harness's string-filename mapping.
  if (Size > MagickPathExtent)
    return 0;

  // The pattern is exactly the fuzz bytes, NUL-terminated by std::string.
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  size_t total = totalMagickFormats();

  // New route 1: configure-info listing funnels the pattern into
  // GlobExpression against every configure entry name.
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t n = 0;
    const MagickCore::ConfigureInfo **list =
      MagickCore::GetConfigureInfoList(pattern.c_str(), &n, exception);
    if (list != (const MagickCore::ConfigureInfo **) NULL)
      MagickCore::RelinquishMagickMemory((void *) list);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // Route 2 (assigned H4): magick-format listing — the pattern is matched
  // against every format name in the magick splay tree via GlobExpression.
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t n = 0;
    const MagickCore::MagickInfo **list =
      MagickCore::GetMagickInfoList(pattern.c_str(), &n, exception);
    if (list != (const MagickCore::MagickInfo **) NULL) {
      // Oracle: a filtered listing can never contain more entries than the
      // listing for the universal pattern "*".
      if (total != 0 && n > total) {
        fprintf(stderr,
                "[oracle:magick-list-subset] pattern matched %zu formats, "
                "but '*' matched only %zu\n", n, total);
        std::abort();
      }
      MagickCore::RelinquishMagickMemory((void *) list);
    }
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // Anchor: identical bytes-to-API mapping as the reference label harness.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"