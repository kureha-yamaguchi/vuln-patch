#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore listing APIs that funnel a user-controlled glob
// pattern straight into GlobExpression (the crash-site function), bypassing
// any image decode. This is route H3: the pattern string IS the fuzz input.
#include <MagickCore/MagickCore.h>

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->string mapping so the recorded PoC
  // ("%[#]%[*\xf7...\x5d") is a valid seed: the whole input becomes the
  // pattern string, no length prefix, no re-encoding.
  if (size > MagickPathExtent)
    return 0;

  // Initialise the library exactly once (matches the Magick++ fuzzer setup
  // path; InitializeMagick is idempotent-safe but we gate it anyway).
  if (!g_init) {
    Magick::InitializeMagick(nullptr);
    g_init = true;
  }

  // Build a NUL-terminated pattern from the raw bytes. data is not guaranteed
  // NUL-terminated, so copy into our own buffer.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == nullptr)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // Drive the fuzzer-owned pattern through each listing API. Every one of
  // these walks the pattern with GlobExpression() over the registered
  // coder/color/configure names, taking the same unchecked bracket path
  // that __tolower_l faulted in. The pattern, including malformed multibyte
  // bracket expressions, is handed in verbatim.
  size_t number_entries = 0;

  const MagickCore::CoderInfo **coders =
    MagickCore::GetCoderInfoList(pattern, &number_entries, exception);
  if (coders != (const MagickCore::CoderInfo **) NULL)
    coders = (const MagickCore::CoderInfo **)
      MagickCore::RelinquishMagickMemory((void *) coders);

  number_entries = 0;
  char **coder_names =
    MagickCore::GetCoderList(pattern, &number_entries, exception);
  if (coder_names != (char **) NULL) {
    for (size_t i = 0; i < number_entries; i++)
      coder_names[i] = MagickCore::DestroyString(coder_names[i]);
    coder_names = (char **)
      MagickCore::RelinquishMagickMemory((void *) coder_names);
  }

  number_entries = 0;
  const MagickCore::ColorInfo **colors =
    MagickCore::GetColorInfoList(pattern, &number_entries, exception);
  if (colors != (const MagickCore::ColorInfo **) NULL)
    colors = (const MagickCore::ColorInfo **)
      MagickCore::RelinquishMagickMemory((void *) colors);

  number_entries = 0;
  char **color_names =
    MagickCore::GetColorList(pattern, &number_entries, exception);
  if (color_names != (char **) NULL) {
    for (size_t i = 0; i < number_entries; i++)
      color_names[i] = MagickCore::DestroyString(color_names[i]);
    color_names = (char **)
      MagickCore::RelinquishMagickMemory((void *) color_names);
  }

  number_entries = 0;
  const MagickCore::ConfigureInfo **configures =
    MagickCore::GetConfigureInfoList(pattern, &number_entries, exception);
  if (configures != (const MagickCore::ConfigureInfo **) NULL)
    configures = (const MagickCore::ConfigureInfo **)
      MagickCore::RelinquishMagickMemory((void *) configures);

  exception = MagickCore::DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"