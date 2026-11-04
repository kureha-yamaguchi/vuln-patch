#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // EXPLORE (H5): drive the same fuzz bytes through GetLocaleInfoList, a
  // sibling GlobExpression caller, before the anchored reference call.
  // This opens a new route into the unbounded bracket parser. Done first so
  // that on the fixed build (where the anchored crash is gone) the fuzzer
  // still explores this path.
  {
    std::string pattern(reinterpret_cast<const char*>(Data), Size);
    try {
      MagickCore::ExceptionInfo *exception =
        MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      const MagickCore::LocaleInfo **messages =
        MagickCore::GetLocaleInfoList(pattern.c_str(), &number_messages,
          exception);
      if (messages != (const MagickCore::LocaleInfo **) NULL)
        messages = (const MagickCore::LocaleInfo **)
          MagickCore::RelinquishMagickMemory((void *) messages);
      exception = MagickCore::DestroyExceptionInfo(exception);
    }
    catch (...) {
    }
  }

  // ANCHOR: identical byte-to-API mapping as the reference harness.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"