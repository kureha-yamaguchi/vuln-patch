#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API we drive directly. These are all declared in the
// MagickCore headers already transitively included by Magick++/Image.h, but we
// reference them through the MagickCore namespace so the C++ wrapper's "using"
// shims do not confuse overload resolution.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-to-API mapping intact: the PoC bytes must
  // flow into GetConfigureInfoList's pattern argument exactly as the string the
  // reference harness builds, so the recorded 12-byte PoC still triggers the
  // GlobExpression path.  We open a NEW ROUTE into GlobExpression here:
  // GetConfigureInfoList() (and GetConfigureList) reach GlobExpression directly
  // via the configure-list pattern matcher, bypassing the LABEL coder /
  // InterpretImageProperties chain the other harnesses walk.

  if (size > MagickPathExtent)
    return 0;

  // NUL-terminated copy of the raw fuzz bytes to use as a glob pattern.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // ROUTE 1 (new): drive the fuzzed bytes as a configure-list glob pattern.
  // GetConfigureInfoList -> GlobExpression -> (SetImageInfo path) -> __tolower_l.
  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
      configure_info = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
  }

  // ROUTE 1b (new): sibling list accessor, same pattern.
  {
    size_t number_options = 0;
    char **configure_list =
      MagickCore::GetConfigureList(pattern, &number_options, exception);
    if (configure_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_options; i++)
          if (configure_list[i] != (char *) NULL)
            configure_list[i] = MagickCore::DestroyString(configure_list[i]);
        configure_list = (char **)
          MagickCore::RelinquishMagickMemory((void *) configure_list);
      }
  }

  // ROUTE 2 (new public entry point for this set): InvokeDelegate reaches
  // InterpretImageProperties -> GlobExpression along a path none of the
  // accepted harnesses walk.  Feed the fuzzed bytes as the image filename so
  // the embedded-property interpreter expands them.
  {
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
    if (image_info != (MagickCore::ImageInfo *) NULL)
      {
        MagickCore::CopyMagickString(image_info->filename, pattern,
          MagickPathExtent);
        MagickCore::Image *image =
          MagickCore::AcquireImage(image_info, exception);
        if (image != (MagickCore::Image *) NULL)
          {
            MagickCore::CopyMagickString(image->filename, pattern,
              MagickPathExtent);
            // decode/encode both set to the fuzzed pattern; this exercises the
            // delegate command interpolation route into property expansion.
            (void) MagickCore::InvokeDelegate(image_info, image, pattern,
              (const char *) NULL, exception);
            image = MagickCore::DestroyImage(image);
          }
        image_info = MagickCore::DestroyImageInfo(image_info);
      }
  }

  exception = MagickCore::DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"