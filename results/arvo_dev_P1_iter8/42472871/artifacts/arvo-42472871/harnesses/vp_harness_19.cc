#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Explore the sibling GlobExpression caller GetLocaleInfoList (H5) using the
// same fuzz bytes as a NUL-terminated pattern, then anchor on the recorded
// PoC path through Magick::Image::read("label:" + fileName) exactly as the
// reference harness does.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // ---- EXPLORATION: drive the same bytes through GetLocaleInfoList ----
  // GetLocaleInfoList(pattern,&n,exception) runs the same unbounded
  // GlobExpression bracket parser over a caller-supplied pattern.
  if (Size <= MagickPathExtent) {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != (char *) NULL) {
      if (Size > 0)
        memcpy(pattern, Data, Size);
      pattern[Size] = '\0';

      try {
        MagickCore::ExceptionInfo *exception =
          MagickCore::AcquireExceptionInfo();
        size_t number_messages = 0;
        const MagickCore::LocaleInfo **messages =
          MagickCore::GetLocaleInfoList(pattern, &number_messages, exception);
        if (messages != (const MagickCore::LocaleInfo **) NULL)
          messages = (const MagickCore::LocaleInfo **)
            MagickCore::RelinquishMagickMemory((void *) messages);
        exception = MagickCore::DestroyExceptionInfo(exception);
      }
      catch (...) {
        // library may throw; swallow and continue to the anchor
      }

      free(pattern);
    }
  }

  // ---- ANCHOR: exact reference byte-to-API mapping (the PoC path) ----
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"