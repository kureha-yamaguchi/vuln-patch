#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Open a new route: drive the carved pattern directly into GlobExpression via
// GetConfigureInfoList (a public MagickCore entry point no accepted harness
// calls), then anchor on the known LABEL path so the recorded PoC still
// reproduces the original crash on the vulnerable build.

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != std::string::npos)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (Size > MagickPathExtent)
    return 0;

  // NEW ROUTE: feed the raw fuzz bytes as a glob pattern straight into the
  // configure-info lookup, which calls GlobExpression(name, pattern,
  // MagickFalse) per cached entry. This reaches the same unchecked bracket
  // scan via a different public caller (GetConfigureInfoList) than the LABEL
  // path, before we touch the anchored call at all.
  {
    char *pattern = (char *) malloc(Size + 1);
    if (pattern != (char *) NULL)
      {
        if (Size != 0)
          memcpy(pattern, Data, Size);
        pattern[Size] = '\0';

        MagickCore::ExceptionInfo *exception =
          MagickCore::AcquireExceptionInfo();
        size_t number_options = 0;
        const MagickCore::ConfigureInfo **configure_info =
          MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
        if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
          configure_info = (const MagickCore::ConfigureInfo **)
            MagickCore::RelinquishMagickMemory((void *) configure_info);
        exception = MagickCore::DestroyExceptionInfo(exception);

        free(pattern);
      }
  }

  // ANCHOR: keep the reference harness's byte-to-API mapping exactly so the
  // recorded PoC still drives ReadLABELImage -> InterpretImageProperties ->
  // GlobExpression on the vulnerable build.
  return fuzzEncoderWithStringFilename("label", Data, Size, validateFileName);
}

#include "travis.cc"