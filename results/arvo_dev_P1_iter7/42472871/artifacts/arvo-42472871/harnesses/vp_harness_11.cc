#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach MagickCore functions through their namespace. The Magick++ headers
// above pull in MagickCore via the C API; use fully-qualified names.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness bytes-to-API mapping: the fuzzed bytes become a
  // NUL-terminated pattern string, exactly as encoder_utils builds its
  // fileName from (Data, Size).
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern from the fuzz input.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE: drive the SAME bytes directly into GlobExpression via the
  // *InfoList public entry points, which call GlobExpression internally with
  // the user-controlled pattern. This reaches the crash-frame region
  // (GlobExpression -> __tolower_l) through a path the label-reader fuzzer
  // never takes, before we reproduce the anchored crash below.
  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
      MagickCore::RelinquishMagickMemory((void *) configure_info);
  }

  // Also hit GlobExpression directly with the fuzzed pattern against a few
  // expressions and both case-sensitivity modes.
  (void) MagickCore::GlobExpression("configure", pattern,
    MagickCore::MagickFalse);
  (void) MagickCore::GlobExpression("configure", pattern,
    MagickCore::MagickTrue);
  (void) MagickCore::GlobExpression("", pattern,
    MagickCore::MagickTrue);

  exception = MagickCore::DestroyExceptionInfo(exception);

  free(pattern);

  // ANCHOR: reproduce the original route into InterpretImageProperties /
  // GlobExpression through the label coder, using the same byte mapping as the
  // reference harness. On the fixed build this returns cleanly and the new
  // route above has already been explored.
  std::string fileName(reinterpret_cast<const char*>(data), size);

  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }

  return 0;
}

#include "travis.cc"