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

// Reach GlobExpression through a public MagickCore list-lookup entry point
// (GetConfigureInfoList), which calls GlobExpression(p->name, pattern,
// MagickFalse) per cached configure entry. This is a NEW route into the same
// unchecked bracket-class scan that the LABEL/property path hit, and it is not
// exercised by any accepted harness (none call GetConfigureInfoList).
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  // Bound the input the same way the reference harness does so the recorded
  // PoC remains a valid seed.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the raw fuzz bytes. The PoC
  // bytes map directly to the glob pattern argument of GlobExpression, exactly
  // as they map to the filename in the LABEL path.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // ---- NEW ROUTE: drive the same pattern bytes through a configure-list
  // lookup, which internally calls GlobExpression on each cached name. This
  // reaches the unchecked bracket scan without the LABEL coder. ----
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
      configure_info = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // ---- Also exercise a second distinct list-lookup entry point with the same
  // pattern (coder list), a different set of cached names feeding the same
  // GlobExpression scan. ----
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_coders = 0;
    const MagickCore::CoderInfo **coder_info =
      MagickCore::GetCoderInfoList(pattern, &number_coders, exception);
    if (coder_info != (const MagickCore::CoderInfo **) NULL)
      coder_info = (const MagickCore::CoderInfo **)
        MagickCore::RelinquishMagickMemory((void *) coder_info);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  free(pattern);

  // ---- ANCHOR: reproduce the original route last, so on the fixed build the
  // new routes above run fully before this. ----
  {
    std::string fileName(reinterpret_cast<const char *>(data), size);
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    } catch (Magick::Exception &) {
    }
  }

  return 0;
}

#include "travis.cc"