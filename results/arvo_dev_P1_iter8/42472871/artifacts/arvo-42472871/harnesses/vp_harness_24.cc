#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Allow a bit extra to make sure we do proper bounds checking in Magick++
  if (Size > MagickPathExtent)
    return 0;

  // Reproduce the reference harness's byte-to-API mapping EXACTLY:
  // build a NUL-terminated std::string straight from the raw bytes and
  // feed it as the filename part of "label:<fileName>".
  std::string fileName(reinterpret_cast<const char *>(Data), Size);

  // Replicate the reference harness's validate() check so the PoC path
  // behaves identically (deny the timeout-prone "%#" sequence).
  bool denied = (fileName.find("%#") != std::string::npos);

  // EXPLORATION (H5): drive the same fuzz bytes, as a GlobExpression
  // pattern, through a sibling public listing entry point -
  // GetLocaleInfoList - which calls GlobExpression(p->tag, pattern, ...)
  // with the caller-supplied pattern. This exercises the same unbounded
  // bracket/range parser via a route no accepted harness takes, BEFORE
  // the anchored crash call, so on the fixed build the fuzzer can keep
  // exploring from here.
  {
    // NUL-terminated pattern buffer owned by us; fuzzer owns the bytes.
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != (char *) NULL) {
      if (Size != 0)
        memcpy(pattern, Data, Size);
      pattern[Size] = '\0';

      MagickCore::ExceptionInfo *exception =
        MagickCore::AcquireExceptionInfo();
      size_t number_messages = 0;
      const MagickCore::LocaleInfo **messages =
        MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
      if (messages != (const MagickCore::LocaleInfo **) NULL)
        messages = (const MagickCore::LocaleInfo **)
          MagickCore::RelinquishMagickMemory((void *) messages);
      exception = MagickCore::DestroyExceptionInfo(exception);

      free(pattern);
    }
  }

  // ANCHOR: the recorded PoC path (LABEL coder, filename-as-text ->
  // InterpretImageProperties -> GlobExpression -> __tolower_l), driven
  // with the raw PoC bytes exactly as the reference harness does.
  if (!denied) {
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &e) {
    }
    catch (...) {
    }
  }

  return 0;
}

#include "travis.cc"