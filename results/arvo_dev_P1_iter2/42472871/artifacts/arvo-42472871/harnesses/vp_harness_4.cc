#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API we exercise as a new route into GlobExpression.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the fuzz input, preserving the
  // exact bytes-to-API mapping used by the reference harness (no re-encoding).
  std::string pattern(reinterpret_cast<const char *>(data), size);

  // NEW ROUTE: reach GlobExpression (the crash frame) directly through the
  // MagickCore list-query public APIs, which call GlobExpression on every
  // registered name using the fuzzed pattern. This exercises the same root
  // cause (unsafe pattern handling / GetUTFCode walk) via a path no accepted
  // harness takes (ReadLABELImage -> InterpretImageProperties).
  ExceptionInfo *exception = AcquireExceptionInfo();

  {
    size_t number_coders = 0;
    char **coders = GetCoderList(pattern.c_str(), &number_coders, exception);
    if (coders != (char **) NULL)
      {
        for (size_t i = 0; i < number_coders; i++)
          if (coders[i] != (char *) NULL)
            coders[i] = (char *) RelinquishMagickMemory((void *) coders[i]);
        coders = (char **) RelinquishMagickMemory((void *) coders);
      }
  }

  {
    size_t number_coders = 0;
    const CoderInfo **coder_info =
      GetCoderInfoList(pattern.c_str(), &number_coders, exception);
    if (coder_info != (const CoderInfo **) NULL)
      coder_info = (const CoderInfo **)
        RelinquishMagickMemory((void *) coder_info);
  }

  {
    size_t number_colors = 0;
    char **colors = GetColorList(pattern.c_str(), &number_colors, exception);
    if (colors != (char **) NULL)
      {
        for (size_t i = 0; i < number_colors; i++)
          if (colors[i] != (char *) NULL)
            colors[i] = (char *) RelinquishMagickMemory((void *) colors[i]);
        colors = (char **) RelinquishMagickMemory((void *) colors);
      }
  }

  {
    size_t number_colors = 0;
    const ColorInfo **color_info =
      GetColorInfoList(pattern.c_str(), &number_colors, exception);
    if (color_info != (const ColorInfo **) NULL)
      color_info = (const ColorInfo **)
        RelinquishMagickMemory((void *) color_info);
  }

  {
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern.c_str(), &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
  }

  exception = DestroyExceptionInfo(exception);

  // Also keep the original anchor route alive so mutations of the PoC still
  // drive ReadLABELImage -> InterpretImageProperties -> GlobExpression.
  {
    Magick::Image image;
    try {
      image.read(std::string("label:") + pattern);
    }
    catch (Magick::Exception &) {
    }
  }

  return 0;
}