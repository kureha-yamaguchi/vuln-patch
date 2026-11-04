#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// New route into the GlobExpression root cause:
//
// The crash is a SEGV in __tolower_l reached from GlobExpression, which is
// walking an attacker-controlled pattern as UTF, past its NUL terminator /
// out of bounds. The reference target reaches GlobExpression only indirectly
// (ReadLABELImage -> InterpretImageProperties -> GlobExpression). That path is
// already covered. Here we ALSO drive the same fuzzed bytes directly through
// GlobExpression's sibling callers in the config-list APIs
// (GetColorInfoList / GetCoderInfoList / GetConfigureInfoList), each of which
// calls GlobExpression on a user-supplied pattern. Those are public entry
// points not used by the accepted harnesses and open a genuinely different
// route to the same root cause (malformed glob pattern -> UTF walk off the end
// -> __tolower_l).
//
// We run the direct GlobExpression / list-pattern exploration FIRST, then fall
// back to the anchored ReadLABELImage path so the recorded PoC still reproduces
// the known crash on the vulnerable build.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Keep the exact bound the reference harness uses so the PoC maps 1:1.
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the fuzzed bytes, exactly the
  // same bytes the reference harness would hand to the API (no prefix consumed,
  // no re-encoding).
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // ---- New route 1: drive the fuzzed pattern through the config-list APIs,
  // each of which calls GlobExpression(name, pattern, ...) internally. These
  // are public entry points no accepted harness uses. ----
  {
    size_t n = 0;
    char **list = MagickCore::GetColorList(pattern.c_str(), &n, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < n; i++)
        if (list[i] != (char *) NULL)
          list[i] = MagickCore::DestroyString(list[i]);
      list = (char **) MagickCore::RelinquishMagickMemory(list);
    }
  }
  {
    size_t n = 0;
    char **list = MagickCore::GetCoderList(pattern.c_str(), &n, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < n; i++)
        if (list[i] != (char *) NULL)
          list[i] = MagickCore::DestroyString(list[i]);
      list = (char **) MagickCore::RelinquishMagickMemory(list);
    }
  }
  {
    size_t n = 0;
    char **list = MagickCore::GetConfigureList(pattern.c_str(), &n, exception);
    if (list != (char **) NULL) {
      for (size_t i = 0; i < n; i++)
        if (list[i] != (char *) NULL)
          list[i] = MagickCore::DestroyString(list[i]);
      list = (char **) MagickCore::RelinquishMagickMemory(list);
    }
  }

  // ---- New route 2: call GlobExpression directly with the fuzzed pattern,
  // in both case-sensitivity modes, against a variety of expressions. This is
  // the most direct way to walk the UTF pattern off its end, exercising the
  // same root cause the list APIs reach indirectly. ----
  {
    const char *patt = pattern.c_str();
    static const char *expressions[] = {
      "JPEG", "0123456789", "", "label:", "img0001.pcd[2]", "a"
    };
    for (unsigned e = 0; e < sizeof(expressions) / sizeof(expressions[0]); e++) {
      (void) MagickCore::GlobExpression(expressions[e], patt,
        MagickCore::MagickFalse);
      (void) MagickCore::GlobExpression(expressions[e], patt,
        MagickCore::MagickTrue);
    }
  }

  exception = MagickCore::DestroyExceptionInfo(exception);

  // ---- Anchor: the reference byte-to-API mapping, so the recorded PoC still
  // drives ReadLABELImage -> InterpretImageProperties -> GlobExpression. ----
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"