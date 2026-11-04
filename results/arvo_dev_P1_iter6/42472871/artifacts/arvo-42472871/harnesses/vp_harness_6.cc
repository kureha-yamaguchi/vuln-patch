#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the parallel GlobExpression caller GetTypeInfoList through the
// public MagickCore type API, driving the fuzzed bytes in as the glob
// pattern.  This exercises the same unchecked bracket-class scan in
// GlobExpression via a different route than the LABEL property path.
using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  static bool initialized = false;
  if (!initialized) {
    MagickCoreGenesis("fuzz", MagickFalse);
    initialized = true;
  }

  // Carve a NUL-terminated pattern string from the fuzz bytes.
  char *pattern = (char *) malloc(Size + 1);
  if (pattern == NULL)
    return 0;
  if (Size > 0)
    memcpy(pattern, Data, Size);
  pattern[Size] = '\0';

  // ROUTE 1: GetTypeInfoList -> GlobExpression(p->name, pattern, MagickFalse)
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_fonts = 0;
    const MagickCore::TypeInfo **fonts =
      GetTypeInfoList(pattern, &number_fonts, exception);
    if (fonts != (const MagickCore::TypeInfo **) NULL)
      fonts = (const MagickCore::TypeInfo **)
        RelinquishMagickMemory((void *) fonts);
    exception = DestroyExceptionInfo(exception);
  }

  // ROUTE 2: GetTypeList -> GetTypeInfoList -> GlobExpression (sibling API)
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_fonts = 0;
    char **names = GetTypeList(pattern, &number_fonts, exception);
    if (names != (char **) NULL) {
      for (size_t i = 0; i < number_fonts; i++)
        if (names[i] != (char *) NULL)
          names[i] = DestroyString(names[i]);
      names = (char **) RelinquishMagickMemory((void *) names);
    }
    exception = DestroyExceptionInfo(exception);
  }

  free(pattern);

  // ANCHOR: drive the same bytes through the recorded LABEL coder path so
  // the seed PoC still reproduces the known crash on the vulnerable build,
  // while the routes above open new ground on the fixed build.
  {
    std::string fileName(reinterpret_cast<const char*>(Data), Size);
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &e) {
    }
  }

  return 0;
}

#include "travis.cc"