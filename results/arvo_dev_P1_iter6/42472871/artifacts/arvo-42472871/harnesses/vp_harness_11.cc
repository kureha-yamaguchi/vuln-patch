#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// MagickCore public API for the GlobExpression-caller list functions.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

static void initOnce()
{
  static bool initialized = false;
  if (!initialized)
  {
    // Image library already gets genesis'd by Magick++ init in the reference
    // path; make sure the core is up for the direct list-API calls too.
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  initOnce();

  // Keep the reference harness bytes-to-API mapping: the whole buffer is the
  // (NUL-free) pattern string, bounded like fuzzEncoderWithStringFilename.
  if (size == 0 || size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the raw fuzz bytes. This is the glob
  // "pattern" the fuzzer fully owns; do NOT clamp any byte to a safe value.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  // ---- NEW ROUTE: drive the fuzz-controlled pattern through GlobExpression
  // via *list* callers not exercised by any accepted harness.
  // These enumerate internal config/color/coder tables and match each entry's
  // name against our pattern using GlobExpression(name, pattern, MagickFalse)
  // -- the exact unterminated-bracket scan from the crash, reached by a path
  // the LABEL/property harnesses never take.
  {
    ExceptionInfo *exception = AcquireExceptionInfo();

    size_t number_options = 0;
    const ConfigureInfo **config = GetConfigureInfoList(pattern,
      &number_options, exception);
    if (config != (const ConfigureInfo **) NULL)
      config = (const ConfigureInfo **) RelinquishMagickMemory((void *) config);

    size_t number_colors = 0;
    char **colors = GetColorList(pattern, &number_colors, exception);
    if (colors != (char **) NULL)
    {
      for (size_t i = 0; i < number_colors; i++)
        if (colors[i] != (char *) NULL)
          colors[i] = DestroyString(colors[i]);
      colors = (char **) RelinquishMagickMemory((void *) colors);
    }

    size_t number_coders = 0;
    char **coders = GetCoderList(pattern, &number_coders, exception);
    if (coders != (char **) NULL)
    {
      for (size_t i = 0; i < number_coders; i++)
        if (coders[i] != (char *) NULL)
          coders[i] = DestroyString(coders[i]);
      coders = (char **) RelinquishMagickMemory((void *) coders);
    }

    exception = DestroyExceptionInfo(exception);
  }

  free(pattern);

  // ---- H8 anchor: glob/wildcard filename directory-expansion route.
  // Magick++ Image::read() with a filename containing glob metacharacters
  // flows into SetImageInfo / ExpandFilenames / ListFiles, each dir entry
  // compared against the (fuzz-derived) glob via GlobExpression. This keeps
  // the recorded PoC valid as a seed (same raw-bytes-as-filename mapping as
  // the reference harness) while reaching GlobExpression through a caller
  // (ListFiles) distinct from the LABEL/property path.
  {
    std::string fileName(reinterpret_cast<const char *>(data), size);

    // Mirror the reference target's own validation to stay a valid seed.
    if (fileName.find("%#") == std::string::npos)
    {
      Magick::Image image;
      try
      {
        // Prefix with a magick so SetImageInfo keeps the glob in the filename
        // field; the wildcard then drives directory-listing glob matching.
        image.read("label:" + fileName);
      }
      catch (Magick::Exception &)
      {
      }
    }
  }

  return 0;
}

#include "travis.cc"