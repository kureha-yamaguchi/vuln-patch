#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Bring the MagickCore list APIs into scope. These are public C entry points
// that each call GlobExpression(name, pattern, MagickFalse) directly against
// cached config entries -- a DIFFERENT route into the unchecked bracket scan
// than the LABEL/InterpretImageProperties path the reference harness walks.
#include <MagickCore/MagickCore.h>

// This harness opens a NEW ROUTE to GlobExpression via the configure-info
// lookup entry point GetConfigureInfoList, which no accepted harness calls.
// We feed the SAME PoC bytes (the whole fuzz range, no prefix, no re-encode)
// as the glob PATTERN, so the fuzzer starts inside the right dialect and its
// mutations of the recorded PoC exercise the bracket-class scan against a
// different set of cached names than the LABEL path uses.
//
// The anchor (reference byte-to-API mapping) is preserved below: we also run
// the exact label-read path so the recorded PoC still reaches the known site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- NEW ROUTE: drive the raw fuzz bytes through GetConfigureInfoList ----
  // GetConfigureInfoList(pattern, &n, exception) iterates configure entries and
  // calls GlobExpression(p->name, pattern, MagickFalse) for each -- the same
  // unchecked bracket scan, reached without the LABEL coder.
  if (size <= MagickPathExtent) {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL) {
      if (size != 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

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

  // ---- ANCHOR: preserve the reference harness byte-to-API mapping exactly ----
  // This keeps the recorded PoC a valid seed and, on the fixed build, lets the
  // whole harness run so the fuzzer explores the configure-info route above.
  return fuzzEncoderWithStringFilename("label", data, size);
}

#include "travis.cc"