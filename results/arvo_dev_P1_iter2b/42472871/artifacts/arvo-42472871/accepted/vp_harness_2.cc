#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <cstddef>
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

// New route into GlobExpression: the public registry-listing APIs take a
// caller-supplied glob pattern and match it against every registered name.
// Feed the very same fuzzed bytes (unmodified) as the pattern.
static void probeRegistryGlobs(const char *pattern)
{
  MagickCore::ExceptionInfo
    *exception;

  size_t
    count;

  exception=MagickCore::AcquireExceptionInfo();

  // Coder registry (char ** list).
  count=0;
  char **coders=MagickCore::GetCoderList(pattern,&count,exception);
  if (coders != (char **) NULL)
    {
      for (size_t i=0; i < count; i++)
        if (coders[i] != (char *) NULL)
          coders[i]=(char *) MagickCore::RelinquishMagickMemory(coders[i]);
      coders=(char **) MagickCore::RelinquishMagickMemory(coders);
    }

  // Coder registry (info list).
  count=0;
  const MagickCore::CoderInfo **coder_infos=
    MagickCore::GetCoderInfoList(pattern,&count,exception);
  if (coder_infos != (const MagickCore::CoderInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) coder_infos);

  // Color registry (char ** list).
  count=0;
  char **colors=MagickCore::GetColorList(pattern,&count,exception);
  if (colors != (char **) NULL)
    {
      for (size_t i=0; i < count; i++)
        if (colors[i] != (char *) NULL)
          colors[i]=(char *) MagickCore::RelinquishMagickMemory(colors[i]);
      colors=(char **) MagickCore::RelinquishMagickMemory(colors);
    }

  // Color registry (info list).
  count=0;
  const MagickCore::ColorInfo **color_infos=
    MagickCore::GetColorInfoList(pattern,&count,exception);
  if (color_infos != (const MagickCore::ColorInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) color_infos);

  // Configure registry.
  count=0;
  const MagickCore::ConfigureInfo **configure_infos=
    MagickCore::GetConfigureInfoList(pattern,&count,exception);
  if (configure_infos != (const MagickCore::ConfigureInfo **) NULL)
    MagickCore::RelinquishMagickMemory((void *) configure_infos);

  exception=MagickCore::DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  // NUL-terminated copy of the raw bytes, used verbatim as a glob pattern.
  char *pattern=(char *) malloc(Size+1);
  if (pattern == (char *) NULL)
    return 0;
  if (Size != 0)
    memcpy(pattern,Data,Size);
  pattern[Size]='\0';

  // 1) New route: registry list APIs -> GlobExpression(name, pattern, ...).
  probeRegistryGlobs(pattern);

  // Also glob the pattern with any embedded "%[...]" key stripped down to
  // the bracket contents, as InterpretImageProperties would pass it.
  {
    const char *open=strstr(pattern,"%[");
    if (open != (const char *) NULL)
      {
        const char *start=open+2;
        const char *close=strchr(start,']');
        size_t len=(close != (const char *) NULL) ? (size_t) (close-start) :
          strlen(start);
        std::string inner(start,len);
        probeRegistryGlobs(inner.c_str());
      }
  }
  free(pattern);

  // 2) Anchored route: identical bytes-to-API mapping as the reference
  //    harness (label:<data>) -> ReadImage -> ReadLABELImage ->
  //    InterpretImageProperties -> GlobExpression.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"