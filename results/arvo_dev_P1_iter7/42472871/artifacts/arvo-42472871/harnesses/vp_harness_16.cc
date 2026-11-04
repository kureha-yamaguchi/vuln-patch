#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API so we can open an alternative route into the
// same region (InterpretImageProperties -> GlobExpression -> __tolower_l)
// directly via the C-level entry points, instead of going exclusively
// through Magick::Image::read.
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
  // Bound the input exactly like the reference harness does.
  if (Size > MagickPathExtent)
    return 0;

  // --- NEW ROUTE ---------------------------------------------------------
  // Before replaying the anchor, drive the same bytes directly into
  // InterpretImageProperties() through the public C API.  This reaches the
  // crash region (InterpretImageProperties -> GlobExpression -> __tolower_l)
  // without going through ReadImage/ReadLABELImage, i.e. a different call
  // path into the same root cause.  On a fixed build this route runs to
  // completion and the fuzzer can explore it from here.
  {
    // Build a NUL-terminated embedded-text string from the raw bytes.
    char *text = (char *) malloc(Size + 1);
    if (text != (char *) NULL)
      {
        if (Size > 0)
          memcpy(text, Data, Size);
        text[Size] = '\0';

        ExceptionInfo *exception = AcquireExceptionInfo();
        ImageInfo *image_info = AcquireImageInfo();

        // Interpret with image==NULL first (the embed_text path that does not
        // need a real image), then with a real acquired image so the property
        // / artifact expansion machinery runs on the same bytes.
        char *interpreted = InterpretImageProperties(image_info,
          (MagickCore::Image *) NULL, text, exception);
        if (interpreted != (char *) NULL)
          interpreted = DestroyString(interpreted);

        MagickCore::Image *image = AcquireImage(image_info, exception);
        if (image != (MagickCore::Image *) NULL)
          {
            char *interpreted2 = InterpretImageProperties(image_info, image,
              text, exception);
            if (interpreted2 != (char *) NULL)
              interpreted2 = DestroyString(interpreted2);
            image = DestroyImage(image);
          }

        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        free(text);
      }
  }

  // --- ANCHOR ------------------------------------------------------------
  // Keep the reference harness's exact byte-to-API mapping so the recorded
  // PoC remains a valid seed: label:<raw bytes>.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"