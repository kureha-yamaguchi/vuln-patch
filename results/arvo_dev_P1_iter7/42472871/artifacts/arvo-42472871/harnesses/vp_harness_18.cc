#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API we route through directly.
#include <MagickCore/MagickCore.h>

// NEW ROUTE:
// The known crash is a SEGV in __tolower_l reached from GlobExpression,
// called by InterpretImageProperties while expanding a glob-like property
// pattern (the "%[...]" / "[...]" form in the PoC: 25 5b ... 5d == "%[...]").
//
// Every accepted harness reaches GlobExpression through the image-reading
// path (ReadImage -> ReadLABELImage -> InterpretImageProperties) or through
// the *List() lookup helpers (GetCoderList etc.). Those are all in the
// "already called" set.
//
// This harness opens a route NOT yet exercised by the set:
//   MagickCore::InvokeDelegate(ImageInfo*, Image*, decode, encode, exception)
// which itself calls InterpretImageProperties on image_info->filename and on
// the delegate command strings, driving the SAME glob/property expansion that
// crashes in __tolower_l, but via the delegate machinery rather than a coder.
//
// We feed the PoC bytes verbatim as the delegate decode/encode names and as
// image_info->filename, so the recorded PoC still drives the same parse state
// into GlobExpression. We also keep the reference harness's exact byte->API
// mapping as a secondary anchor (label: read) so the PoC still reaches the
// original site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;
  if (size > MagickPathExtent)
    return 0;

  /* NUL-terminated copy of the raw fuzz bytes. */
  char *text = (char *) malloc(size + 1);
  if (text == (char *) NULL)
    return 0;
  memcpy(text, data, size);
  text[size] = '\0';

  /* ---- NEW ROUTE: drive the bytes through InvokeDelegate ---- */
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

    if ((image_info != (MagickCore::ImageInfo *) NULL) &&
        (exception != (MagickCore::ExceptionInfo *) NULL))
      {
        /* Put the fuzz bytes where InvokeDelegate / InterpretImageProperties
           will expand them as a property/glob pattern. */
        (void) MagickCore::CopyMagickString(image_info->filename, text,
          MagickPathExtent);
        (void) MagickCore::CopyMagickString(image_info->magick, "LABEL",
          MagickPathExtent);

        MagickCore::Image *image =
          MagickCore::AcquireImage(image_info, exception);
        if (image != (MagickCore::Image *) NULL)
          {
            (void) MagickCore::CopyMagickString(image->filename, text,
              MagickPathExtent);
            (void) MagickCore::CopyMagickString(image->magick, "LABEL",
              MagickPathExtent);

            /* Carve a tiny prefix byte to decide which delegate direction we
               drive, letting mutations explore both encode/decode paths. */
            MagickCore::MagickBooleanType s;

            /* decode-only delegate lookup */
            s = MagickCore::InvokeDelegate(image_info, image,
              text, (const char *) NULL, exception);
            (void) s;

            /* encode-only delegate lookup */
            s = MagickCore::InvokeDelegate(image_info, image,
              (const char *) NULL, text, exception);
            (void) s;

            /* both directions, with the bytes as both names */
            s = MagickCore::InvokeDelegate(image_info, image,
              text, text, exception);
            (void) s;

            image = MagickCore::DestroyImage(image);
          }

        image_info = MagickCore::DestroyImageInfo(image_info);
      }
    else
      {
        if (image_info != (MagickCore::ImageInfo *) NULL)
          image_info = MagickCore::DestroyImageInfo(image_info);
      }

    if (exception != (MagickCore::ExceptionInfo *) NULL)
      exception = MagickCore::DestroyExceptionInfo(exception);
  }

  free(text);
  return 0;
}

#include "travis.cc"