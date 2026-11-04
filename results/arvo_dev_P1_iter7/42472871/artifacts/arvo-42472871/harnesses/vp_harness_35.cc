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
#include <vector>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

// Route: feed glob patterns through the configure registry. Its list
// lookup matches every configure entry name against the pattern with
// GlobExpression. These are the same patterns the label coder would
// pass to GlobExpression via InterpretImageProperties for "%[...]".
static void probeConfigurePattern(const std::string &pattern)
{
  if (pattern.empty())
    return;
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
  size_t number_options = 0;
  const MagickCore::ConfigureInfo **list =
    MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
      exception);
  if (list != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) list);
  exception = MagickCore::DestroyExceptionInfo(exception);
}

// Pull out every "%[...]" body, exactly as InterpretImageProperties
// would see it, and use each as a glob pattern.
static void extractPatterns(const std::string &s,
  std::vector<std::string> &out)
{
  size_t pos = 0;
  while (pos < s.size()) {
    size_t start = s.find("%[", pos);
    if (start == std::string::npos)
      break;
    size_t body = start + 2;
    size_t depth = 1;
    size_t i = body;
    for (; i < s.size(); i++) {
      if (s[i] == '[')
        depth++;
      else if (s[i] == ']') {
        depth--;
        if (depth == 0)
          break;
      }
    }
    if (i >= s.size()) {
      out.push_back(s.substr(body));
      break;
    }
    out.push_back(s.substr(body, i - body));
    pos = i + 1;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(Data), Size);
  if (!validateFileName(fileName))
    return 0;

  // Keep only up to the first NUL, matching how C-string APIs see it.
  std::string cstr(fileName.c_str());

  // New route first: same bytes as glob patterns through the configure
  // registry.
  std::vector<std::string> patterns;
  extractPatterns(cstr, patterns);
  for (size_t i = 0; i < patterns.size() && i < 16; i++)
    probeConfigurePattern(patterns[i]);
  probeConfigurePattern(cstr);

  // Anchor: original label coder route with the unmodified bytes.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"