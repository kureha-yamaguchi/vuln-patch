#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

// MagickCore public entry points for the sibling GlobExpression callers.
#include <MagickCore/MagickCore.h>

// One-time library init mirroring the project's fuzz setup.
static void ensureInit(void)
{
  static bool initialized = false;
  if (!initialized)
  {
    // Magick::InitializeMagick is reached transitively through the C++ Image
    // ctor in the reference harness; calling the core init here is safe and
    // idempotent for the list APIs we invoke directly.
    MagickCoreGenesis((char *) NULL, MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the reference harness's bytes-to-API mapping so the recorded PoC
  // stays a valid seed: the fuzz bytes become the filename portion.
  if (size > MagickPathExtent)
    return 0;

  ensureInit();

  // The fuzz bytes ARE the filename payload (same as fuzzEncoderWithStringFilename).
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // ---- Route 1 (new caller of GlobExpression): GetColorList / GetColorInfoList ----
  // These public list APIs pass a caller-supplied pattern straight into
  // GlobExpression(p->name, pattern, MagickFalse). This is a DIFFERENT entry
  // path into the same unchecked bracket-class scan than the LABEL/property
  // path of the recorded crash. We drive the fuzz-controlled bytes in as the
  // pattern BEFORE the anchored read(), so on a fixed build the whole harness
  // runs and the fuzzer explores this route.
  {
    // Build a NUL-terminated pattern buffer from the raw fuzz bytes.
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL)
    {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      ExceptionInfo *exception = AcquireExceptionInfo();

      size_t number_colors = 0;
      char **color_list = GetColorList(pattern, &number_colors, exception);
      if (color_list != (char **) NULL)
      {
        for (size_t i = 0; i < number_colors; i++)
          if (color_list[i] != (char *) NULL)
            color_list[i] = DestroyString(color_list[i]);
        color_list = (char **) RelinquishMagickMemory(color_list);
      }

      size_t number_coders = 0;
      const CoderInfo **coder_list =
        GetCoderInfoList(pattern, &number_coders, exception);
      if (coder_list != (const CoderInfo **) NULL)
        coder_list = (const CoderInfo **) RelinquishMagickMemory(
          (void *) coder_list);

      size_t number_options = 0;
      const ConfigureInfo **config_list =
        GetConfigureInfoList(pattern, &number_options, exception);
      if (config_list != (const ConfigureInfo **) NULL)
        config_list = (const ConfigureInfo **) RelinquishMagickMemory(
          (void *) config_list);

      exception = DestroyExceptionInfo(exception);
      free(pattern);
    }
  }

  // ---- Route 2 (anchor): Magick::Image::read via filename ----------------
  // This drives the same bytes into ReadImage -> SetImageInfo (MIME/magic
  // detection, GetMimeInfo -> GlobExpression on the attacker-controlled
  // filename) and, for the LABEL magick, into InterpretImageProperties ->
  // GlobExpression. We prepend a magick prefix so the library takes a
  // concrete coder branch instead of having to rediscover it, while the
  // fuzzer owns the filename bytes that feed the glob scan.
  try
  {
    Magick::Image image;
    // "label:" matches the recorded PoC's coder so the PoC seed still fires,
    // and routes the filename through InterpretImageProperties/GlobExpression.
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &)
  {
  }
  catch (std::exception &)
  {
  }

  return 0;
}