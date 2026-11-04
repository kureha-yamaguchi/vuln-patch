#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore public API for the new route (H5: GetLocaleInfoList path -> GlobExpression)
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzz bytes (the pattern).
  std::string fileName(reinterpret_cast<const char *>(Data), Size);

  // ---- NEW ROUTE (explored BEFORE the anchored crash) ----
  // Drive the same attacker-controlled bytes into GlobExpression through a
  // different public entry point: GetLocaleInfoList(pattern, &n, exception).
  // This exercises the bracket-expression parser (the root cause) via the
  // locale-list query path, which no accepted harness reaches.
  try {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_messages = 0;
    const MagickCore::LocaleInfo **messages =
      MagickCore::GetLocaleInfoList(fileName.c_str(), &number_messages,
        exception);
    if (messages != (const MagickCore::LocaleInfo **) NULL)
      messages = (const MagickCore::LocaleInfo **)
        MagickCore::RelinquishMagickMemory((void *) messages);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }
  catch (...) {
    return 0;
  }

  // ---- ANCHOR: reproduce the reference harness's exact byte-to-API mapping ----
  Magick::Image image;
  try {
    image.read(std::string("label") + ":" + fileName);
  }
  catch (Magick::Exception &e) {
  }
  catch (...) {
  }

  return 0;
}

#include "travis.cc"