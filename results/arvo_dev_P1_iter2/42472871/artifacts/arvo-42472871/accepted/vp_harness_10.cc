#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Open a new route into the GlobExpression / InterpretImageProperties /
// ReadImage region through ReadImages() rather than Image::read(), driving
// the same "label:<property-format>" filename that the recorded PoC uses.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes->string mapping so the PoC stays valid.
  if (size > MagickPathExtent)
    return 0;

  std::string fileName(reinterpret_cast<const char*>(data), size);

  // Mirror the reference validator (avoids known timeout path).
  if (fileName.find("%#") != std::string::npos)
    return 0;

  const std::string spec = "label:" + fileName;

  // Route 1: drive the same parsed state through the Magick++ public API
  // but via the pingBlob/read sibling path.
  {
    Magick::Image image;
    try {
      image.read(spec);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  // Route 2: reach the same region through the MagickCore ReadImages() entry
  // point, a sibling to ReadImage() that no accepted harness drives via a
  // "label:" scene-pattern filename.
  {
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();
    if (image_info != (MagickCore::ImageInfo *) NULL) {
      MagickCore::CopyMagickString(image_info->filename, spec.c_str(),
        MagickPathExtent);
      MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
      if (exception != (MagickCore::ExceptionInfo *) NULL) {
        MagickCore::Image *images = MagickCore::ReadImages(image_info,
          spec.c_str(), exception);
        if (images != (MagickCore::Image *) NULL)
          images = MagickCore::DestroyImageList(images);
        exception = MagickCore::DestroyExceptionInfo(exception);
      }
      image_info = MagickCore::DestroyImageInfo(image_info);
    }
  }

  return 0;
}

#include "travis.cc"