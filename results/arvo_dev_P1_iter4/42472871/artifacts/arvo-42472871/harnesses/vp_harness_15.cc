#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Project C API in the touched region (SetImageInfo -> GlobExpression bracket walk)
#include <MagickCore/MagickCore.h>

static bool validateFileName(const std::string &fileName)
{
  if (fileName.find("%#") != std::string::npos)
    return false;
  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  // Keep per-input work small and bounded like the reference harness.
  if (Size > MagickPathExtent)
    return 0;

  // ---- NEW ROUTE (run FIRST, before the anchor) ----
  // Drive the fuzzer-controlled bytes DIRECTLY through SetImageInfo, which is
  // the sibling parse of the malformed bracket field (H4). SetImageInfo is the
  // function called inside GlobExpression's scene-detection branch; here we make
  // it re-parse a bracket subscript taken straight from the fuzz input.
  //
  // We build the variant container ourselves: force a trailing ']' and an
  // embedded '[' so the scene-detection / subscript parsing branch is taken,
  // and splice the fuzz bytes into the interior so the fuzzer owns the
  // multibyte/malformed content that drives GetUTFOctets past the terminator.
  {
    // Construct interior from the fuzz bytes, then guarantee bracket shape.
    std::string interior(reinterpret_cast<const char *>(Data), Size);

    // Ensure there is an embedded '[' and a trailing ']' so SetImageInfo takes
    // the subscript/scene parsing path. Do NOT clamp the interior bytes.
    std::string filename;
    filename.reserve(interior.size() + 8);
    filename.append("label:");
    // Embed a '[' near the front if the fuzzer didn't supply one, but keep the
    // fuzzer bytes intact so it can also supply its own.
    filename.push_back('[');
    filename.append(interior);
    filename.push_back(']');

    // Guard: if the bytes alone already overflow the filename buffer, skip the
    // direct SetImageInfo variant (CopyMagickString would truncate anyway).
    if (filename.size() < MagickPathExtent)
      {
        ExceptionInfo *exception = AcquireExceptionInfo();
        ImageInfo *image_info = AcquireImageInfo();
        if ((image_info != (ImageInfo *) NULL) &&
            (exception != (ExceptionInfo *) NULL))
          {
            (void) CopyMagickString(image_info->filename, filename.c_str(),
              MagickPathExtent);
            // This re-parses the bracketed subscript/scene list, taking the
            // same unchecked bracket walk the crash depends on, via a route no
            // accepted harness exercises.
            (void) SetImageInfo(image_info, 0, exception);
          }
        if (image_info != (ImageInfo *) NULL)
          image_info = DestroyImageInfo(image_info);
        if (exception != (ExceptionInfo *) NULL)
          exception = DestroyExceptionInfo(exception);
      }
  }

  // ---- ANCHOR ----
  // Preserve the reference harness's exact bytes-to-API mapping so the recorded
  // PoC remains a valid seed: read("label:" + raw-fuzz-bytes). This drives the
  // same input through ReadLABELImage -> InterpretImageProperties ->
  // GlobExpression, and also reaches the uncovered Magick::Image::read entry.
  {
    std::string fileName(reinterpret_cast<const char *>(Data), Size);
    if (validateFileName(fileName))
      {
        Magick::Image image;
        try {
          image.read("label:" + fileName);
        }
        catch (Magick::Exception &e) {
        }
        catch (std::exception &e) {
        }
      }
  }

  return 0;
}

#include "travis.cc"