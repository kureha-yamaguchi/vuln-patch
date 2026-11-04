#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the uncovered route-in listing APIs that call GlobExpression with a
// user-supplied pattern. These are declared in MagickCore public headers,
// pulled in transitively by Magick++/Image.h. Qualify with MagickCore:: to
// avoid namespace-resolution errors in the C++ translation unit.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping intact for the anchored
  // crash path (label: encoder via Magick++ read), but first drive the SAME
  // bytes through the uncovered *InfoList glob-pattern route into
  // GlobExpression (H3). Both exercise the same unchecked bracket walk.

  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the fuzz bytes. The listing
  // APIs take a C string pattern; the fuzzer owns the whole range.
  std::string pattern(reinterpret_cast<const char *>(data), size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // H3 route 1: coder info list glob pattern -> GlobExpression
  {
    size_t number_coders = 0;
    const MagickCore::CoderInfo **list =
      MagickCore::GetCoderInfoList(pattern.c_str(), &number_coders, exception);
    if (list != (const MagickCore::CoderInfo **) NULL)
      list = (const MagickCore::CoderInfo **)
        MagickCore::RelinquishMagickMemory((void *) list);
  }

  // H3 route 2: coder name list glob pattern -> GlobExpression
  {
    size_t number_coders = 0;
    char **list =
      MagickCore::GetCoderList(pattern.c_str(), &number_coders, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number_coders; i++)
          if (list[i] != (char *) NULL)
            list[i] = MagickCore::DestroyString(list[i]);
        list = (char **) MagickCore::RelinquishMagickMemory(list);
      }
  }

  // H3 route 3: color info list glob pattern -> GlobExpression
  {
    size_t number_colors = 0;
    const MagickCore::ColorInfo **list =
      MagickCore::GetColorInfoList(pattern.c_str(), &number_colors, exception);
    if (list != (const MagickCore::ColorInfo **) NULL)
      list = (const MagickCore::ColorInfo **)
        MagickCore::RelinquishMagickMemory((void *) list);
  }

  // H3 route 4: color name list glob pattern -> GlobExpression
  {
    size_t number_colors = 0;
    char **list =
      MagickCore::GetColorList(pattern.c_str(), &number_colors, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number_colors; i++)
          if (list[i] != (char *) NULL)
            list[i] = MagickCore::DestroyString(list[i]);
        list = (char **) MagickCore::RelinquishMagickMemory(list);
      }
  }

  // H3 route 5: configure info list glob pattern -> GlobExpression
  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **list =
      MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
        exception);
    if (list != (const MagickCore::ConfigureInfo **) NULL)
      list = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) list);
  }

  exception = MagickCore::DestroyExceptionInfo(exception);

  // Anchor: preserve the reference harness's exact byte-to-API mapping so the
  // recorded PoC still reaches the known label: crash site. This keeps the
  // PoC a valid seed while the above opens the new listing-API route.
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

#include "travis.cc"