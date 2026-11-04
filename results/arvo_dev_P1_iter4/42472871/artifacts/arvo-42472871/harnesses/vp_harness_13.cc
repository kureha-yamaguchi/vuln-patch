#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Bring the MagickCore C API into scope. The Magick++ headers pull it in
// under the MagickCore namespace; we qualify everything explicitly to avoid
// the ambiguity errors from the previous build.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Initialize the library once.
  static bool initialized = []() {
    MagickCore::MagickCoreGenesis("fuzz", MagickCore::MagickFalse);
    return true;
  }();
  (void) initialized;

  if (size == 0)
    return 0;

  // Keep per-input work bounded.
  if (size > MagickPathExtent)
    size = MagickPathExtent;

  // Carve the controlling field: the glob PATTERN comes straight from the
  // fuzz bytes (same bytes-to-string mapping as the reference harness, which
  // builds a std::string from (Data,Size)). This is the value the root-cause
  // statement says GlobExpression trusts to be well-formed and NUL-terminated.
  std::string pattern(reinterpret_cast<const char *>(data), size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // ROUTE H3: drive the fuzzer-controlled bracket pattern into GlobExpression
  // via the public *InfoList listing APIs. Each of these walks every entry's
  // name through GlobExpression(name, pattern, ...) with the unchecked
  // bracket/range walk that over-reads on malformed multi-byte '[...]'.
  //
  // These are the NEW ROUTE (none of the accepted harnesses call them as a
  // real decode-free listing path with a fuzzer-owned pattern) — we exercise
  // them BEFORE anything else so that on a fixed build the whole harness runs.

  {
    size_t number_coders = 0;
    const MagickCore::CoderInfo **coders =
      MagickCore::GetCoderInfoList(pattern.c_str(), &number_coders, exception);
    if (coders != (const MagickCore::CoderInfo **) NULL)
      (void) MagickCore::RelinquishMagickMemory((void *) coders);
  }

  {
    size_t number_coders = 0;
    char **coder_list =
      MagickCore::GetCoderList(pattern.c_str(), &number_coders, exception);
    if (coder_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_coders; i++)
          if (coder_list[i] != (char *) NULL)
            coder_list[i] = MagickCore::DestroyString(coder_list[i]);
        (void) MagickCore::RelinquishMagickMemory((void *) coder_list);
      }
  }

  {
    size_t number_colors = 0;
    const MagickCore::ColorInfo **colors =
      MagickCore::GetColorInfoList(pattern.c_str(), &number_colors, exception);
    if (colors != (const MagickCore::ColorInfo **) NULL)
      (void) MagickCore::RelinquishMagickMemory((void *) colors);
  }

  {
    size_t number_colors = 0;
    char **color_list =
      MagickCore::GetColorList(pattern.c_str(), &number_colors, exception);
    if (color_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_colors; i++)
          if (color_list[i] != (char *) NULL)
            color_list[i] = MagickCore::DestroyString(color_list[i]);
        (void) MagickCore::RelinquishMagickMemory((void *) color_list);
      }
  }

  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **config =
      MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
        exception);
    if (config != (const MagickCore::ConfigureInfo **) NULL)
      (void) MagickCore::RelinquishMagickMemory((void *) config);
  }

  // Direct exercise of the crash-site function itself with both case modes,
  // so the fuzzer can drive the malformed-bracket over-read against a
  // non-empty expression string too (the range comparison branch).
  {
    std::string expr = "abcdefghijklmnopqrstuvwxyz0123456789";
    (void) MagickCore::GlobExpression(expr.c_str(), pattern.c_str(),
      MagickCore::MagickTrue);
    (void) MagickCore::GlobExpression(expr.c_str(), pattern.c_str(),
      MagickCore::MagickFalse);
  }

  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}