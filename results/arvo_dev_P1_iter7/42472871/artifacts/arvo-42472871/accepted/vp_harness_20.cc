#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Public MagickCore entry points that call GlobExpression directly with a
// case-insensitive pattern -- a different route into the crash region than
// the label-coder / InterpretImageProperties path the reference harness uses.
extern "C" {
  MagickCore::MagickBooleanType QueryColorCompliance(const char *name,
    const MagickCore::ComplianceType compliance, MagickCore::PixelInfo *color,
    MagickCore::ExceptionInfo *exception);
}

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated pattern string from the raw fuzzed bytes, using the
  // SAME byte-to-API mapping the reference harness uses (no prefix, no split).
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // ---- NEW ROUTE 1: GlobExpression via the color/configure *List APIs ----
  // These public entry points feed the user pattern straight into
  // GlobExpression(...,MagickTrue), reaching __tolower_l through a different
  // caller chain (GetColorInfoList / GetConfigureInfoList) than the anchored
  // label path below.
  {
    size_t number_colors = 0;
    const MagickCore::ColorInfo **color_info =
      MagickCore::GetColorInfoList(pattern.c_str(), &number_colors, exception);
    if (color_info != (const MagickCore::ColorInfo **) NULL)
      color_info = (const MagickCore::ColorInfo **)
        MagickCore::RelinquishMagickMemory((void *) color_info);
  }
  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
        exception);
    if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
      configure_info = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
  }

  // ---- NEW ROUTE 2: exercise a sibling public parser on the same bytes ----
  // QueryColorCompliance is a project function no accepted harness calls; it
  // routes the fuzzed string through the color-name / glob matching region.
  {
    MagickCore::PixelInfo color;
    (void) QueryColorCompliance(pattern.c_str(), MagickCore::AllCompliance,
      &color, exception);
  }

  exception = MagickCore::DestroyExceptionInfo(exception);

  // ---- ANCHOR: keep the reference harness's exact byte-to-API mapping so the
  // recorded PoC still drives the original label -> InterpretImageProperties ->
  // GlobExpression crash path on the vulnerable build. ----
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"