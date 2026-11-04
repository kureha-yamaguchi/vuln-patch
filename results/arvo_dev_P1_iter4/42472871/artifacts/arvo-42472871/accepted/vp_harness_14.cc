#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach GlobExpression via the public info-list APIs (H3) as well as the
// original label: coder path that drives InterpretImageProperties.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Anchor: feed the PoC bytes to the label: coder exactly as the reference
  // harness does.  The fuzzer's first input is the recorded PoC, which must
  // reach the known crash site through this call.
  fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);

  // EXPLORE (H3): drive the same fuzz bytes directly into GlobExpression via
  // the public *InfoList(pattern,...) listing APIs.  These callers never
  // sanitize the pattern string, so a malformed bracket glob reaches the same
  // unchecked bracket walk from a completely different entry path (no image
  // decode).  On the fixed build, where the crash is gone, this whole block
  // runs and the fuzzer explores the listing routes from here.
  if (Size == 0)
    return 0;
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the fuzz bytes.
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  ExceptionInfo *exception = AcquireExceptionInfo();

  // GetCoderInfoList / GetCoderList
  {
    size_t number_coders = 0;
    const CoderInfo **coders =
      GetCoderInfoList(pattern.c_str(), &number_coders, exception);
    if (coders != (const CoderInfo **) NULL)
      (void) RelinquishMagickMemory((void *) coders);

    char **coder_list =
      GetCoderList(pattern.c_str(), &number_coders, exception);
    if (coder_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_coders; i++)
          coder_list[i] = DestroyString(coder_list[i]);
        (void) RelinquishMagickMemory((void *) coder_list);
      }
  }

  // GetColorInfoList / GetColorList
  {
    size_t number_colors = 0;
    const ColorInfo **colors =
      GetColorInfoList(pattern.c_str(), &number_colors, exception);
    if (colors != (const ColorInfo **) NULL)
      (void) RelinquishMagickMemory((void *) colors);

    char **color_list =
      GetColorList(pattern.c_str(), &number_colors, exception);
    if (color_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_colors; i++)
          color_list[i] = DestroyString(color_list[i]);
        (void) RelinquishMagickMemory((void *) color_list);
      }
  }

  // GetConfigureInfoList
  {
    size_t number_options = 0;
    const ConfigureInfo **config =
      GetConfigureInfoList(pattern.c_str(), &number_options, exception);
    if (config != (const ConfigureInfo **) NULL)
      (void) RelinquishMagickMemory((void *) config);
  }

  // Also exercise GlobExpression directly via a public-ish surface: since the
  // listing APIs ultimately call it, call it here too with the pattern both as
  // pattern and as a short expression so both case-sensitivities are walked.
  {
    const std::string expr = "x";
    (void) GlobExpression(expr.c_str(), pattern.c_str(), MagickTrue);
    (void) GlobExpression(expr.c_str(), pattern.c_str(), MagickFalse);
  }

  exception = DestroyExceptionInfo(exception);

  return 0;
}

#include "travis.cc"