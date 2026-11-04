#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include <MagickCore/MagickCore.h>

using namespace MagickCore;

// H3 route: drive the fuzzed filename bytes through GlobExpression via the
// *InfoList lookup public APIs (GetCoderInfoList / GetColorInfoList /
// GetConfigureInfoList), which all call GlobExpression(name, pattern,
// MagickFalse) over cached names with a caller-supplied pattern.  This opens
// a new route into the unchecked bracket-class scan that does not go through
// the LABEL coder / InterpretImageProperties path.  Then we also replay the
// anchored read("label:" + fileName) path so the recorded PoC still reaches
// its own site on the vulnerable build.

static void InitOnce()
{
  static bool initialized = false;
  if (!initialized)
  {
    MagickCoreGenesis("/tmp/encoder_label_fuzzer", MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  InitOnce();

  // Allow a bit extra to make sure we do proper bounds checking.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the fuzz bytes.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ---- New route 1: coder info list lookup (GlobExpression over coder names).
  {
    size_t number_coders = 0;
    const CoderInfo **coder_list =
      GetCoderInfoList(pattern, &number_coders, exception);
    if (coder_list != (const CoderInfo **) NULL)
      coder_list = (const CoderInfo **)
        RelinquishMagickMemory((void *) coder_list);
  }

  // ---- New route 2: color info list lookup (GlobExpression over color names).
  {
    size_t number_colors = 0;
    const ColorInfo **color_list =
      GetColorInfoList(pattern, &number_colors, exception);
    if (color_list != (const ColorInfo **) NULL)
      color_list = (const ColorInfo **)
        RelinquishMagickMemory((void *) color_list);
  }

  // ---- New route 3: configure info list lookup.
  {
    size_t number_options = 0;
    const ConfigureInfo **config_list =
      GetConfigureInfoList(pattern, &number_options, exception);
    if (config_list != (const ConfigureInfo **) NULL)
      config_list = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) config_list);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);

  // ---- Anchor: replay the PoC's own path so the recorded seed still reaches
  // its known crash site (same bytes-to-API mapping as the reference harness).
  std::string fileName(reinterpret_cast<const char*>(data), size);
  if (fileName.find("%#") == std::string::npos)
  {
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &) {
    }
  }

  return 0;
}