#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the MagickCore pattern-matching entry points directly: these all feed
// the attacker-controlled pattern into GlobExpression() the same way the LABEL
// coder path does via InterpretImageProperties, and none of them are fuzzed
// today. They share the exact root cause named in the crash report.
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

// Drive the same fuzzed string through sibling GlobExpression call sites.
static void exerciseGlobSiblings(const std::string &pattern)
{
  ExceptionInfo *exception = AcquireExceptionInfo();
  size_t number = 0;

  // GetCoderList -> GlobExpression(name, pattern, MagickTrue)
  {
    char **list = GetCoderList(pattern.c_str(), &number, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory(list);
      }
  }

  // GetColorList -> GlobExpression
  {
    number = 0;
    char **list = GetColorList(pattern.c_str(), &number, exception);
    if (list != (char **) NULL)
      {
        for (size_t i = 0; i < number; i++)
          if (list[i] != (char *) NULL)
            list[i] = DestroyString(list[i]);
        list = (char **) RelinquishMagickMemory(list);
      }
  }

  // GetCoderInfoList -> GlobExpression
  {
    number = 0;
    const CoderInfo **info = GetCoderInfoList(pattern.c_str(), &number, exception);
    if (info != (const CoderInfo **) NULL)
      info = (const CoderInfo **) RelinquishMagickMemory((void *) info);
  }

  // GetColorInfoList -> GlobExpression
  {
    number = 0;
    const ColorInfo **info = GetColorInfoList(pattern.c_str(), &number, exception);
    if (info != (const ColorInfo **) NULL)
      info = (const ColorInfo **) RelinquishMagickMemory((void *) info);
  }

  // GetConfigureInfoList -> GlobExpression
  {
    number = 0;
    const ConfigureInfo **info = GetConfigureInfoList(pattern.c_str(), &number,
      exception);
    if (info != (const ConfigureInfo **) NULL)
      info = (const ConfigureInfo **) RelinquishMagickMemory((void *) info);
  }

  // IsGlob exercises the same token.c UTF-walking logic on the raw pattern.
  (void) IsGlob(pattern.c_str());

  exception = DestroyExceptionInfo(exception);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // ANCHOR: identical bytes-to-API mapping as the reference harness so the
  // recorded PoC remains a valid seed and drives the original LABEL path:
  //   label:<fuzzed-bytes>  ->  ReadLABELImage -> InterpretImageProperties
  //   -> GlobExpression -> __tolower_l
  fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);

  // EXPLORE: feed the very same bytes (as a pattern) straight into the other
  // GlobExpression call sites, reaching the same root-cause frame along paths
  // the LABEL-coder fix would not touch.
  if (Size <= MagickPathExtent)
    {
      std::string pattern(reinterpret_cast<const char *>(Data), Size);
      try {
        exerciseGlobSiblings(pattern);
      }
      catch (...) {
      }
    }

  return 0;
}

#include "travis.cc"