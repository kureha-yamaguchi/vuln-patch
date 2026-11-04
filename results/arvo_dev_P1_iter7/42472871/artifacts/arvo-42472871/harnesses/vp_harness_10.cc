#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the GlobExpression bracket-parsing root cause through a different
// public enumeration entry point than the accepted set uses.
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness bytes-to-API mapping: the fuzzed bytes become a
  // NUL-terminated pattern string (same construction the PoC was shaped for).
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzzed bytes (data is not terminated).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // ---- NEW ROUTE ----
  // GetConfigureInfoList() internally calls GlobExpression(name, pattern, ...)
  // over every registered configure entry, exercising the exact same
  // bracket/UTF-octet pattern walk named in the crash stack, but reached
  // through a public entry point no accepted harness calls. The fuzzed bytes
  // are the glob pattern, so a malformed "[...]" drives the same parse.
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
    exception = DestroyExceptionInfo(exception);
  }

  // Also drive GlobExpression directly with the fuzzed pattern against a couple
  // of fixed expressions, both case-sensitive and case-insensitive, so the
  // case-folding path (LocaleCompare / tolower) is forced on the same bytes.
  {
    (void) GlobExpression("configure", pattern, MagickFalse);
    (void) GlobExpression("configure", pattern, MagickTrue);
    (void) GlobExpression("", pattern, MagickTrue);
  }

  free(pattern);

  // ---- ANCHOR ----
  // Preserve the original PoC route: label: decode -> InterpretImageProperties
  // -> GlobExpression. Same bytes, same string construction as the reference
  // harness, so the recorded PoC remains a valid seed.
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