#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach the MagickCore C API directly for the new route-in.
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the fuzzed bytes become
  // the "label:" filename, which ReadLABELImage hands to
  // InterpretImageProperties -> GlobExpression. The PoC "%[#]%[*...]" is a
  // property-expansion string with an unterminated '[' bracket class.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzzed payload.
  char *payload = (char *) malloc(size + 1);
  if (payload == NULL)
    return 0;
  if (size != 0)
    memcpy(payload, data, size);
  payload[size] = '\0';

  // NEW ROUTE: instead of Magick::Image::read("label:" + fileName), drive the
  // same bytes into the label coder through the MagickCore BlobToImage entry
  // point, with the fuzzed bytes placed in image_info->filename so that
  // ReadLABELImage's InterpretImageProperties(image_info->filename) walks the
  // same attacker-controlled glob expression.
  ImageInfo *image_info = AcquireImageInfo();
  if (image_info == (ImageInfo *) NULL) {
    free(payload);
    return 0;
  }

  // Select the label coder and place the fuzzed string as the filename the
  // coder will interpret as a property-expansion template.
  (void) CopyMagickString(image_info->magick, "LABEL", MagickPathExtent);
  (void) CopyMagickString(image_info->filename, payload, MagickPathExtent);

  ExceptionInfo *exception = AcquireExceptionInfo();

  // BlobToImage -> ReadImage -> ReadLABELImage -> InterpretImageProperties ->
  // GlobExpression. The blob content is irrelevant to the LABEL coder; it reads
  // from image_info->filename. Supply the payload as blob too so the path is
  // exercised with non-empty input.
  Image *image = BlobToImage(image_info, payload, size, exception);
  if (image != (Image *) NULL)
    image = DestroyImageList(image);

  // Also drive the same bytes through InterpretImageProperties explicitly as an
  // additional probe into the touched region: a second, direct call so the
  // pattern walk is exercised without the coder wrapper. This reaches
  // GlobExpression on a fresh ImageInfo whose filename is the fuzzed glob.
  {
    ExceptionInfo *e2 = AcquireExceptionInfo();
    char *interpreted = InterpretImageProperties(image_info, (Image *) NULL,
      payload, e2);
    if (interpreted != (char *) NULL)
      interpreted = DestroyString(interpreted);
    e2 = DestroyExceptionInfo(e2);
  }

  exception = DestroyExceptionInfo(exception);
  image_info = DestroyImageInfo(image_info);
  free(payload);
  return 0;
}

#include "travis.cc"