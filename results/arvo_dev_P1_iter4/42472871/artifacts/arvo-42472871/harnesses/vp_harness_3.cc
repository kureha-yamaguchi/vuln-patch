#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore listing APIs that call GlobExpression on a raw, user-supplied
// pattern string.  These are declared by the MagickCore headers pulled in
// transitively through Magick++/Image.h.
extern "C" {
  char **GetCoderList(const char *pattern, size_t *number_coders,
    ExceptionInfo *exception);
  char **GetColorList(const char *pattern, size_t *number_colors,
    ExceptionInfo *exception);
  const ConfigureInfo **GetConfigureInfoList(const char *pattern,
    size_t *number_options, ExceptionInfo *exception);
}

static void driveListingAPIs(const char *pattern)
{
  ExceptionInfo *exception = AcquireExceptionInfo();

  // H3 route 1: coder-list glob pattern path.
  {
    size_t number_coders = 0;
    char **list = GetCoderList(pattern, &number_coders, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number_coders; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory(list);
      }
  }

  // H3 route 2: color-list glob pattern path.
  {
    size_t number_colors = 0;
    char **list = GetColorList(pattern, &number_colors, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number_colors; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory(list);
      }
  }

  // H3 route 3: configure-list glob pattern path.
  {
    size_t number_options = 0;
    const ConfigureInfo **list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (list != (const ConfigureInfo **) NULL)
      list = (const ConfigureInfo **) RelinquishMagickMemory((void *) list);
  }

  exception = DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  // Keep the reference harness's byte-to-API mapping intact for the anchor.
  if (Size > MagickPathExtent)
    return 0;

  // One-time library init via the Magick++ layer (mirrors reference setup
  // by constructing an Image, which guarantees MagickCore is initialised).
  static bool initialised = false;
  if (!initialised)
    {
      Magick::Image warmup;
      initialised = true;
    }

  // The fuzzer owns the full pattern string; no image container required.
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  // EXPLORE FIRST: run the new H3 route (listing-API glob pattern walk) over
  // the same bytes so that on the fixed build this code is reached and the
  // fuzzer can explore from here.  The over-read in GlobExpression's bracket
  // walk fires here if the pattern is a malformed multi-byte bracket glob.
  driveListingAPIs(pattern.c_str());

  return 0;
}

#include "travis.cc"