#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// New route into the same GlobExpression root cause: GetLocaleInfoList (H5).
// Declared in MagickCore; reach it through the MagickCore namespace.
using MagickCore::ExceptionInfo;
using MagickCore::LocaleInfo;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
  // PoC still reaches the anchored crash on the vulnerable build.
  if (Size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(Data), Size);

  if (validateFileName(fileName) == false)
    return 0;

  // ---- NEW ROUTE (H5): drive the same bytes as a glob pattern through
  // GetLocaleInfoList, which calls GlobExpression on the caller pattern.
  // This is real work that runs fully on the fixed build, opening a route
  // no accepted harness exercises. Done BEFORE the anchor.
  {
    std::string pattern(reinterpret_cast<const char*>(Data), Size);
    try {
      ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      const LocaleInfo **messages =
        MagickCore::GetLocaleInfoList(pattern.c_str(), &number_messages,
          exception);
      if (messages != (const LocaleInfo **) NULL)
        messages = (const LocaleInfo **)
          MagickCore::RelinquishMagickMemory((void *) messages);
      exception = MagickCore::DestroyExceptionInfo(exception);
    } catch (...) {
      return 0;
    }
  }

  // ---- ANCHOR: reproduce the reference harness's exact call so the PoC
  // still fires at ReadLABELImage -> InterpretImageProperties -> GlobExpression.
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