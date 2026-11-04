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

// Pull in the MagickCore C API we want to drive directly.  We use the
// fully-qualified MagickCore:: namespace because Magick++ headers pull the
// C declarations into that namespace.
using MagickCore::ExceptionInfo;
using MagickCore::ConfigureInfo;
using MagickCore::CoderInfo;

extern "C" {
  MagickCore::ExceptionInfo *AcquireExceptionInfo(void);
  MagickCore::ExceptionInfo *DestroyExceptionInfo(MagickCore::ExceptionInfo *);
  const MagickCore::ConfigureInfo **GetConfigureInfoList(const char *,
    size_t *, MagickCore::ExceptionInfo *);
  const MagickCore::CoderInfo **GetCoderInfoList(const char *,
    size_t *, MagickCore::ExceptionInfo *);
  void *RelinquishMagickMemory(void *);
}

//
// This harness opens a NEW ROUTE into GlobExpression that no accepted harness
// walks: instead of driving the pattern through ReadLABELImage ->
// InterpretImageProperties, we drive the SAME attacker-controlled pattern
// bytes straight into GetConfigureInfoList(), a public MagickCore entry point
// whose "called by" chain reaches GlobExpression directly
// (GetConfigureInfoList -> GlobExpression(p->path, pattern, MagickFalse)).
//
// The root cause (unterminated '[' bracket-class scan in GlobExpression that
// advances the pattern pointer past the NUL terminator) is reached here
// through a completely different caller, with a completely different
// expression string (the configure entry paths/names rather than image
// property text), so the crash stack enters the region via a sibling route.
//
// We keep the PoC's byte-to-API mapping intact: the whole fuzz buffer is used
// verbatim as a NUL-terminated pattern string with no prefix, no length
// field, no re-encoding.  Mutations of the recorded PoC therefore feed
// GlobExpression the same class of malformed bracket patterns.
//
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Allow a bit extra to match the reference harness bounds behaviour.
  if (size > MagickPathExtent)
    return 0;

  // Initialize MagickCore exactly once.
  static bool initialized = false;
  if (!initialized) {
    MagickCore::MagickCoreGenesis(NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  // Build a NUL-terminated pattern string from the raw fuzz bytes.
  // This is the same bytes-to-string mapping the reference harness uses for
  // the filename (std::string(Data, Size)); we just route it into a different
  // GlobExpression caller.
  std::string pattern(reinterpret_cast<const char *>(data), size);

  ExceptionInfo *exception = AcquireExceptionInfo();

  // ROUTE 1: GetConfigureInfoList -> GlobExpression over configure entries.
  // This caller passes the user pattern as the glob pattern argument against
  // each cached configure path/name.  A malformed "[...]" pattern triggers the
  // same unchecked bracket scan as the PoC, but reached via a sibling API.
  {
    size_t number_options = 0;
    const ConfigureInfo **configure_info =
      GetConfigureInfoList(pattern.c_str(), &number_options, exception);
    if (configure_info != (const ConfigureInfo **) NULL)
      configure_info = (const ConfigureInfo **)
        RelinquishMagickMemory((void *) configure_info);
  }

  // ROUTE 2: GetCoderInfoList -> GlobExpression over coder entries.
  // A second, distinct GlobExpression caller driven by the same bytes, so the
  // fuzzer can find a bracket-overrun against a different cached name set.
  {
    size_t number_coders = 0;
    const CoderInfo **coder_info =
      GetCoderInfoList(pattern.c_str(), &number_coders, exception);
    if (coder_info != (const CoderInfo **) NULL)
      coder_info = (const CoderInfo **)
        RelinquishMagickMemory((void *) coder_info);
  }

  exception = DestroyExceptionInfo(exception);
  return 0;
}

#include "travis.cc"