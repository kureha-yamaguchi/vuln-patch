#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

#include <MagickCore/MagickCore.h>

#include <string>

// Open a NEW route into GlobExpression: GetConfigureInfoList(pattern,...) calls
// GlobExpression(p->name, pattern, MagickFalse) directly with the caller-supplied
// pattern. Passing the raw PoC bytes (an unterminated/overrunning bracket group)
// as the pattern reaches the same unchecked bracket scan in GlobExpression, but
// via a path this set has not walked (GetConfigureInfoList), yielding a crash
// stack through a new region function.
//
// GetConfigureInfoList is in the "not yet exercised" list and is NOT called by
// any accepted harness.

static bool g_initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size)
{
  if (!g_initialized)
  {
    MagickCore::MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    g_initialized = true;
  }

  // Keep the reference harness's byte-to-API mapping: the fuzz bytes become a
  // NUL-terminated C string with no prefix, no re-encoding, no length field.
  if (Size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the raw fuzz bytes (never assume Data is
  // NUL-terminated). This string IS the glob pattern, exactly as the PoC bytes
  // would be interpreted when they flow into GlobExpression.
  std::string pattern(reinterpret_cast<const char *>(Data), Size);

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // NEW ROUTE: drive the raw fuzz bytes straight into GlobExpression via
  // GetConfigureInfoList, which internally calls
  //   GlobExpression(p->name, pattern, MagickFalse)
  // for every cached configure entry. A malformed/unterminated bracket group in
  // `pattern` overruns the pattern buffer inside GlobExpression's '[' scan.
  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_info =
      MagickCore::GetConfigureInfoList(pattern.c_str(), &number_options,
        exception);
    if (configure_info != (const MagickCore::ConfigureInfo **) NULL)
      configure_info = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_info);
  }

  // Also exercise the companion list entry point that routes the same pattern
  // through GlobExpression via a slightly different internal lookup, keeping the
  // raw bytes untouched.
  {
    size_t number_options = 0;
    char **configure_list =
      MagickCore::GetConfigureList(pattern.c_str(), &number_options, exception);
    if (configure_list != (char **) NULL)
    {
      for (size_t i = 0; i < number_options; i++)
        if (configure_list[i] != (char *) NULL)
          configure_list[i] = MagickCore::DestroyString(configure_list[i]);
      configure_list = (char **)
        MagickCore::RelinquishMagickMemory((void *) configure_list);
    }
  }

  exception = MagickCore::DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"