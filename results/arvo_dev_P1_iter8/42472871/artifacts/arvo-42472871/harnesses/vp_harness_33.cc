#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore H5: drive the fuzzed bytes through GetLocaleInfoList, which passes
// the caller-supplied pattern straight into GlobExpression's unbounded bracket
// parser -- the same root cause as the PoC crash -- BEFORE reproducing the
// anchored LABEL-coder path so that on a fixed build the new route still runs.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Keep the reference harness's upper bound so the PoC still flows through.
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern from the raw fuzz bytes (fuzzer owns them).
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  // ---- New route: locale-list query path (H5) ----
  // GetLocaleInfoList(pattern,&n,exception) -> GlobExpression(name,pattern,...)
  try {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_messages = 0;
    const MagickCore::LocaleInfo **messages =
      MagickCore::GetLocaleInfoList(pattern.c_str(), &number_messages,
        exception);
    if (messages != (const MagickCore::LocaleInfo **) NULL)
      messages = (const MagickCore::LocaleInfo **)
        MagickCore::RelinquishMagickMemory((void *) messages);
    exception = MagickCore::DestroyExceptionInfo(exception);
  } catch (...) {
    return 0;
  }

  // ---- Anchor: reproduce the recorded PoC's byte-to-API mapping exactly ----
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"