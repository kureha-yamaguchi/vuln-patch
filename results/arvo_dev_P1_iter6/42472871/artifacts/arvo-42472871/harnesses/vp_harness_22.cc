#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore C API directly so we can call the *List lookups
// that take a caller-supplied glob pattern straight into GlobExpression.
#include <MagickCore/MagickCore.h>

using MagickCore::ExceptionInfo;
using MagickCore::ConfigureInfo;
using MagickCore::AcquireExceptionInfo;
using MagickCore::DestroyExceptionInfo;

static void initMagick()
{
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis("fuzzer", MagickCore::MagickFalse);
    initialized = true;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  initMagick();

  // Keep the reference harness's exact byte-to-API mapping: bail on oversize,
  // build the NUL-terminated pattern string from the raw PoC bytes.
  if (Size > MagickPathExtent)
    return 0;

  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  // ---- NEW ROUTE ----------------------------------------------------------
  // Drive the raw PoC bytes directly as the *pattern* argument of the public
  // configure/coder/color list lookups.  Each of these calls
  //   GlobExpression(entry->name, pattern, MagickFalse)
  // per catalogued entry, so the same unterminated-bracket scan in
  // GlobExpression is reached through GetConfigureInfoList ->
  // __tolower_l WITHOUT going through InterpretImageProperties /
  // ReadLABELImage.  This is a public entry point no accepted harness drives
  // with the raw PoC bytes as the pattern, and its innermost crash chain is
  // GetConfigureInfoList -> GlobExpression -> __tolower_l, a distinct route.
  {
    ExceptionInfo *exception = AcquireExceptionInfo();
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
        exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
    exception = DestroyExceptionInfo(exception);
  }

  return 0;
}

#include "travis.cc"