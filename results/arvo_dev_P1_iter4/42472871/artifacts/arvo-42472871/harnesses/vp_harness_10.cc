#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull MagickCore public API into scope. Magick++ headers already include it,
// but we qualify every call with MagickCore:: to avoid clashes with the
// Magick:: wrapper types of the same name.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's bytes->API mapping: the PoC bytes become the
  // text after "label:". Keep the same bounds behaviour.
  if (size > MagickPathExtent)
    return 0;

  // Build the filename string exactly as fuzzEncoderWithStringFilename does.
  std::string fileName(reinterpret_cast<const char *>(data), size);

  // ANCHOR: drive the PoC bytes through the label: coder, which calls
  // InterpretImageProperties on image_info->filename, which calls
  // GlobExpression on the %[...] property text. This is the recorded route.
  {
    Magick::Image image;
    try {
      image.read("label:" + fileName);
    } catch (Magick::Exception &) {
    } catch (...) {
    }
  }

  // EXPLORE a NEW ROUTE into the same region: call InterpretImageProperties
  // directly on a user-supplied embed_text. ReadLABELImage reaches it with
  // image_info->filename as embed_text; here we feed the fuzz bytes straight
  // into the property expander as embed_text, so the %[...] / GlobExpression
  // bracket walk is exercised without going through the coder dispatch. This
  // reaches InterpretImageProperties through a caller path (direct) that the
  // anchored label: route does not, and runs BEFORE nothing else depends on it.
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

    // Seed the image_info filename with the fuzz bytes too, so that any code
    // path keying off image_info->filename sees the controlled value.
    MagickCore::CopyMagickString(image_info->filename, fileName.c_str(),
      MagickPathExtent);

    // Build an embed_text that keeps the leading '%[' token so the property
    // expander path is taken, then splices in the fuzz bytes. Carve the whole
    // input in; do not clamp.
    std::string embed = "%[" + fileName;

    char *result = MagickCore::InterpretImageProperties(image_info,
      (MagickCore::Image *) NULL, embed.c_str(), exception);
    if (result != (char *) NULL)
      result = MagickCore::DestroyString(result);

    // Also exercise the expander with the raw fuzz bytes as embed_text, in case
    // the leading token steers past the vulnerable branch.
    result = MagickCore::InterpretImageProperties(image_info,
      (MagickCore::Image *) NULL, fileName.c_str(), exception);
    if (result != (char *) NULL)
      result = MagickCore::DestroyString(result);

    image_info = MagickCore::DestroyImageInfo(image_info);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  return 0;
}

#include "travis.cc"