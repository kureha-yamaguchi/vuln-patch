#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: drive the fuzzed bytes through GetLocaleInfoList (a sibling
// GlobExpression caller) BEFORE reproducing the anchored LABEL-coder path,
// so the fixed build exercises the new route and the vulnerable build still
// crashes on the recorded PoC via the label encoder.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Build a NUL-terminated pattern straight from the fuzz bytes.
  std::string pattern(reinterpret_cast<const char*>(Data), Size);

  // ---- NEW ROUTE: GetLocaleInfoList(pattern,...) ----
  // Feed the attacker-controlled pattern into the sibling GlobExpression
  // caller on the locale-list query path.
  try {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_messages = 0;
    const MagickCore::LocaleInfo **messages =
      MagickCore::GetLocaleInfoList(pattern.c_str(), &number_messages, exception);
    if (messages != (const MagickCore::LocaleInfo **) NULL)
      messages = (const MagickCore::LocaleInfo **)
        MagickCore::RelinquishMagickMemory((void *) messages);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }
  catch (...) {
    return 0;
  }

  // ---- ANCHOR: same byte-to-API mapping as the reference harness ----
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"