#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H4: SetImageInfo.
//
// Root cause: GlobExpression's '[...]' range-matching walk advances the
// pattern pointer with GetUTFOctets past '-' / '\\' bytes without
// re-checking for the NUL terminator, so a truncated/multi-byte-mangled
// bracket expression lets the pointer run off the end of the string and
// LocaleToLowercase/__tolower_l over-reads.
//
// The reference harness drives bytes into GlobExpression through
// ReadLABELImage -> InterpretImageProperties.  Inside GlobExpression the
// scene-detection branch ( pattern ends in ']' and contains '[' ) calls
// SetImageInfo on the bracket subscript, a SIBLING re-parse of the same
// malformed bracket field.
//
// This harness opens a NEW ROUTE into that region: it drives the fuzz
// bytes directly through SetImageInfo via the public MagickCore C API
// BEFORE taking the anchored label: read path.  On the fixed build, where
// the GlobExpression over-read is gone, the SetImageInfo route still runs
// and the fuzzer can explore it from there.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Match the reference harness's bounds check so the recorded PoC is a
  // valid seed with the same bytes-to-API mapping.
  if (size > MagickPathExtent)
    return 0;

  // Keep the library initialised exactly once, like the project fuzzers do
  // (encoder_utils.cc / Magick++ perform first-use init).  We still create
  // a throwaway Magick::Image on the first call to force Magick++/MagickCore
  // initialisation before we touch the raw C API.
  static bool initialised = false;
  if (!initialised) {
    Magick::Image warmup;
    initialised = true;
  }

  // --------------------------------------------------------------------
  // NEW ROUTE: drive the fuzz bytes straight into SetImageInfo.
  //
  // We build a bracket-ending filename in the ImageInfo so the scene /
  // subscript parse inside SetImageInfo (MagickCore/image.c) runs on a
  // fuzzer-controlled, possibly malformed, '[' ... ']' field.  We prefix
  // "label:" to force the LABEL coder magick, then splice the fuzz bytes
  // and guarantee a trailing ']' so the scene-detection branch is taken.
  // --------------------------------------------------------------------
  {
    MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    MagickCore::ImageInfo *image_info = MagickCore::AcquireImageInfo();

    // Construct: "label:[" + fuzz-bytes + "]"  -- bounded to the buffer.
    // The leading '[' and trailing ']' make GlobExpression/SetImageInfo
    // enter the bracket subscript path; the interior is fuzzer-owned so
    // libFuzzer can mutate in the malformed multibyte octets that drive
    // GetUTFOctets past the terminator.
    char filename[MagickPathExtent];
    size_t pos = 0;
    const char prefix[] = "label:[";
    for (size_t i = 0; prefix[i] != '\0' && pos < MagickPathExtent - 2; i++)
      filename[pos++] = prefix[i];
    for (size_t i = 0; i < size && pos < MagickPathExtent - 2; i++)
      filename[pos++] = (char) data[i];
    filename[pos++] = ']';   // ensure trailing ']' -> scene-detection branch
    filename[pos] = '\0';

    MagickCore::CopyMagickString(image_info->filename, filename,
      MagickPathExtent);

    // Direct call into the sibling parse site.  This reaches SetImageInfo
    // (and, through it, the scene subscript walk) along a route none of the
    // accepted harnesses take.
    (void) MagickCore::SetImageInfo(image_info, 0, exception);

    image_info = MagickCore::DestroyImageInfo(image_info);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  // --------------------------------------------------------------------
  // ANCHOR: reproduce the recorded PoC mapping through the LABEL coder,
  // preserving a trailing ']' and an embedded '[' so the SetImageInfo
  // scene path inside GlobExpression is exercised on the same bytes.
  // --------------------------------------------------------------------
  {
    std::string fileName(reinterpret_cast<const char *>(data), size);

    // Guarantee the bracket shape the scene-detection branch needs, while
    // leaving all interior bytes under the fuzzer's control.
    if (fileName.find('[') == std::string::npos)
      fileName.insert(0, "[");
    if (fileName.empty() || fileName.back() != ']')
      fileName.push_back(']');

    Magick::Image image;
    try {
      image.read("label:" + fileName);
    }
    catch (Magick::Exception &) {
    }
    catch (std::exception &) {
    }
  }

  return 0;
}

#include "travis.cc"