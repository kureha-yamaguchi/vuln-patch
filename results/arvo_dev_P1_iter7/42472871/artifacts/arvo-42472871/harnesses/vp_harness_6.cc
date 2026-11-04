#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API we exercise directly to open a NEW ROUTE
// into GlobExpression: the *List() entry points (GetColorList, GetCoderList,
// GetColorInfoList, GetCoderInfoList, GetConfigureInfoList) all call
// GlobExpression(pattern, pattern, ...) with the fuzzed pattern as BOTH the
// expression and the pattern argument. The reported crash was reached via
// InterpretImageProperties -> GlobExpression; these list functions reach the
// same faulting frame (__tolower_l inside GlobExpression) through a completely
// different call chain that no accepted harness drives.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Enforce the same bounds the reference harness uses so the recorded PoC
  // maps identically onto the string we feed the library.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern straight from the fuzzed bytes (same
  // bytes-to-API mapping as fuzzEncoderWithStringFilename: raw copy, NUL
  // terminated, no re-encoding).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ---- NEW ROUTE: drive the fuzzed pattern through the resource-list
  // entry points, each of which internally calls GlobExpression with the
  // pattern as both expression and pattern. This exercises the same root
  // cause (GlobExpression mishandling of the pattern, down into
  // __tolower_l) via call chains no existing harness touches. ----

  {
    size_t number_colors = 0;
    char **list = GetColorList(pattern, &number_colors, exception);
    if (list != (char **) NULL)
      list = (char **) RelinquishMagickMemory(list);
  }

  {
    size_t number_colors = 0;
    const ColorInfo **list = GetColorInfoList(pattern, &number_colors, exception);
    if (list != (const ColorInfo **) NULL)
      list = (const ColorInfo **) RelinquishMagickMemory((void *) list);
  }

  {
    size_t number_coders = 0;
    char **list = GetCoderList(pattern, &number_coders, exception);
    if (list != (char **) NULL)
      list = (char **) RelinquishMagickMemory(list);
  }

  {
    size_t number_coders = 0;
    const CoderInfo **list = GetCoderInfoList(pattern, &number_coders, exception);
    if (list != (const CoderInfo **) NULL)
      list = (const CoderInfo **) RelinquishMagickMemory((void *) list);
  }

  {
    size_t number_options = 0;
    const ConfigureInfo **list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (list != (const ConfigureInfo **) NULL)
      list = (const ConfigureInfo **) RelinquishMagickMemory((void *) list);
  }

  // ---- Direct probe of the faulting function plus a metamorphic oracle.
  // GlobExpression with equal expression and pattern must be reflexive for
  // a correct matcher (a string always matches itself, modulo the special
  // early-returns the function itself documents). We only assert the
  // case-insensitive result is at least as permissive as the
  // case-sensitive one, which must hold for any correct implementation:
  // matching with case folding can never be stricter than exact matching.
  {
    Magick::MagickBooleanType cs =
      GlobExpression(pattern, pattern, Magick::MagickFalse);
    Magick::MagickBooleanType ci =
      GlobExpression(pattern, pattern, Magick::MagickTrue);

    // If exact (case-sensitive) matching succeeded, case-insensitive must
    // also succeed; otherwise the case-folding path diverged for the same
    // input in a way no correct matcher would.
    if (cs == Magick::MagickTrue && ci != Magick::MagickTrue) {
      fprintf(stderr,
        "[oracle:glob-case-monotonic] case-sensitive matched but "
        "case-insensitive did not for identical expression/pattern\n");
      std::abort();
    }
  }

  // Anchor: reproduce the original route via the public C++ API so the
  // recorded PoC still drives the known crash site on the vulnerable build,
  // and so the fuzzer explores from here on the fixed build.
  {
    std::string fileName(pattern, size);
    Magick::Image image;
    try {
      image.read(std::string("label:") + fileName);
    }
    catch (Magick::Exception &e) {
    }
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"