#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull the MagickCore C API declarations we call directly.
#include <MagickCore/MagickCore.h>

using MagickCore::ExceptionInfo;
using MagickCore::ConfigureInfo;

static bool initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!initialized) {
    // The Magick++ fuzz scaffolding (utils.cc) normally performs genesis via
    // the Magick::InitializeMagick path invoked by fuzzEncoderWithStringFilename;
    // ensure MagickCore is up before we call its C API directly.
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  // Keep the reference harness's byte-to-API mapping intact: the raw fuzz bytes
  // become a NUL-terminated pattern string with no prefix, no length header.
  if (size > MagickPathExtent)
    return 0;

  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // NEW ROUTE: drive the raw PoC bytes straight into GlobExpression through
  // GetConfigureInfoList -- a public entry point no accepted harness calls.
  // GetConfigureInfoList(pattern, &n, exception) matches each configure entry's
  // name against 'pattern' via GlobExpression(p->name, pattern, MagickFalse),
  // reaching the same unterminated-bracket scan without ReadLABELImage.
  {
    ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
    exception = MagickCore::DestroyExceptionInfo(exception);
  }

  free(pattern);
  return 0;
}

#include "travis.cc"