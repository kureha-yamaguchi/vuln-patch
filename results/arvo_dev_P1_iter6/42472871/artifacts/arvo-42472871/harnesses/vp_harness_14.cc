#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Open a NEW route into GlobExpression via GetConfigureInfoList, a caller
// chain not exercised by any accepted harness.  GetConfigureInfoList(pattern,
// ...) passes the caller-supplied pattern straight to
// GlobExpression(p->name, pattern, MagickFalse) for every cached configure
// entry, which is the same unchecked bracket-class scan named in the crash.
// The fuzzer owns the whole pattern string (carved from the raw bytes), so an
// unterminated '[...]' group drives the same out-of-bounds pattern advance
// along a path the LABEL coder never touches.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static bool initialized = false;
  if (!initialized)
  {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  if (size == 0)
    return 0;

  // Keep per-input work small and bound the pattern length like the
  // reference harness does.
  if (size > MagickPathExtent)
    return 0;

  // Carve a NUL-terminated pattern straight from the fuzz bytes.  Give
  // libFuzzer the whole range: do not clamp or sanitize the bracket/multibyte
  // octets that control the vulnerable scan.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  memcpy(pattern, data, size);
  pattern[size] = '\0';

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // Route 1: configure list lookup -> GlobExpression(p->name, pattern, ...)
  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
      configure_info = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
  }

  exception = MagickCore::DestroyExceptionInfo(exception);

  free(pattern);
  return 0;
}

#include "travis.cc"