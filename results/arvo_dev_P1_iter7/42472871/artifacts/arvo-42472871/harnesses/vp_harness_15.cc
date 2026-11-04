#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

#include <MagickCore/MagickCore.h>

// Oracle: GlobExpression documents that an empty pattern or a "*" pattern
// matches anything (returns MagickTrue). Any correct implementation must obey
// this regardless of the expression. Check it against the fuzzed expression.
static void CheckGlobContract(const char *expr)
{
  if (GlobExpression(expr, "", MagickFalse) != MagickTrue)
    {
      fprintf(stderr, "[oracle:glob-empty-pattern] empty pattern did not match\n");
      std::abort();
    }
  if (GlobExpression(expr, "*", MagickFalse) != MagickTrue)
    {
      fprintf(stderr, "[oracle:glob-star-pattern] '*' pattern did not match\n");
      std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Keep the reference harness's byte-to-API mapping for the PoC: the raw
  // bytes become a NUL-terminated string fed to the interpreter, exactly like
  // ReadLABELImage passes image_info->filename to InterpretImageProperties.
  if (size > (size_t) MagickPathExtent)
    return 0;

  char *text = (char *) malloc(size + 1);
  if (text == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(text, data, size);
  text[size] = '\0';

  // Route 1: drive the fuzzed string straight through GlobExpression as a
  // pattern (the crash-frame function), and enforce its documented contract.
  (void) GlobExpression("abc", text, MagickFalse);
  (void) GlobExpression("abc", text, MagickTrue);
  (void) GlobExpression(text, "*", MagickFalse);
  CheckGlobContract(text);

  // Route 2: reach InterpretImageProperties directly (a public entry point
  // into the crash region) via our own ImageInfo/Image, bypassing
  // Magick::Image::read and ReadLABELImage. This exercises the same
  // GlobExpression path that the original crash walked, but through a
  // distinct caller and call order.
  ExceptionInfo *exception = AcquireExceptionInfo();
  ImageInfo *image_info = AcquireImageInfo();

  // Give the image_info a filename derived from the fuzzed bytes as well, so
  // the %[...] property-expansion machinery has realistic material.
  (void) CopyMagickString(image_info->filename, text, MagickPathExtent);

  Image *image = AcquireImage(image_info, exception);
  if (image != (Image *) NULL)
    {
      // Interpret the fuzzed string as embedded formatting text: this is the
      // exact call ReadLABELImage makes, but issued here on an image we own.
      char *interpreted = InterpretImageProperties(image_info, image, text,
        exception);
      if (interpreted != (char *) NULL)
        interpreted = DestroyString(interpreted);

      // Also feed the filename form, mirroring ReadLABELImage's actual arg.
      char *interpreted2 = InterpretImageProperties(image_info, image,
        image_info->filename, exception);
      if (interpreted2 != (char *) NULL)
        interpreted2 = DestroyString(interpreted2);

      image = DestroyImage(image);
    }

  image_info = DestroyImageInfo(image_info);
  exception = DestroyExceptionInfo(exception);

  free(text);
  return 0;
}

#include "travis.cc"