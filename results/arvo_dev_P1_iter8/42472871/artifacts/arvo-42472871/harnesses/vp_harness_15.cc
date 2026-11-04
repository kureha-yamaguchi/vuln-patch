#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull the MagickCore C API into scope for the exploration route.
using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Allow a bit extra to make sure we do proper bounds checking in Magick++.
  if (size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char *>(data), size);

  // EXPLORATION ROUTE (H5): drive the same attacker-controlled bytes, as a
  // NUL-terminated glob pattern, into GetLocaleInfoList -> GlobExpression.
  // This exercises a public listing entry point that no accepted harness
  // reaches, and runs BEFORE the anchored LABEL read so that on a fixed
  // build the fuzzer still explores this route.
  {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL)
      {
        if (size != 0)
          memcpy(pattern, data, size);
        pattern[size] = '\0';

        MagickCore::ExceptionInfo *exception =
          MagickCore::AcquireExceptionInfo();
        if (exception != (MagickCore::ExceptionInfo *) NULL)
          {
            try {
              size_t number_messages = 0;
              const MagickCore::LocaleInfo **messages =
                MagickCore::GetLocaleInfoList(pattern, &number_messages,
                  exception);
              if (messages != (const MagickCore::LocaleInfo **) NULL)
                messages = (const MagickCore::LocaleInfo **)
                  MagickCore::RelinquishMagickMemory((void *) messages);
            }
            catch (...) {
            }
            exception = MagickCore::DestroyExceptionInfo(exception);
          }
        free(pattern);
      }
  }

  // ANCHOR: reproduce the reference harness's exact byte-to-API mapping.
  if ((validateFileName(fileName)) == false)
    return 0;

  Magick::Image image;
  try {
    image.read("label:" + fileName);
  }
  catch (Magick::Exception &e) {
  }
  catch (...) {
  }

  return 0;
}

#include "travis.cc"