#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// H1 variant — open a NEW route into GlobExpression that no accepted harness
// walks. The accepted harnesses reach GlobExpression only through the *Info /
// *List lookup helpers (GetColorInfoList, GetCoderInfoList, GetTypeInfoList,
// GetPolicyInfoList, GetMagickInfoList, GetConfigureInfoList...) and through the
// LABEL coder via fuzzEncoderWithStringFilename.
//
// This harness instead drives the SAME fuzz bytes (the recorded PoC glob
// pattern) through GetConfigureInfoList — a configure-option pattern lookup
// which is NOT in the 'already call' list and which, per the static call graph,
// also calls GlobExpression(p->name, pattern, MagickFalse). The out-of-bounds
// bracket scan is the same root cause, reached along a route this set has not
// taken. GetConfigureInfoList iterates the configure cache and matches each
// entry name against the attacker-supplied pattern, so the malformed
// '[...]'-with-multibyte-overrun pattern hits the unchecked pointer advance.

using MagickCore::ExceptionInfo;
using MagickCore::ConfigureInfo;
using MagickCore::AcquireExceptionInfo;
using MagickCore::DestroyExceptionInfo;
using MagickCore::GetConfigureInfoList;
using MagickCore::RelinquishMagickMemory;
using MagickCore::MagickCoreGenesis;

static bool initialized = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!initialized) {
    MagickCoreGenesis((char *) NULL, MagickCore::MagickFalse);
    initialized = true;
  }

  // Match the reference harness's bounds check and byte-to-API mapping: the
  // fuzz bytes become a NUL-terminated pattern string exactly as the PoC was
  // shaped (no prefix, no re-encoding, no length byte). The PoC's own glob
  // pattern "%[#]%[*\xf7...\x5d" ends in ']' and contains '[', which drives the
  // bracket-class scan inside GlobExpression.
  if (size > MagickPathExtent)
    return 0;

  // Build a NUL-terminated copy of the fuzz bytes — this is the glob pattern.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // Route #1 (new): configure-option pattern lookup -> GlobExpression.
  // This exercises GetConfigureInfoList, a public entry point no accepted
  // harness calls, and reaches the same unchecked bracket scan with the same
  // attacker-controlled pattern bytes.
  size_t number_options = 0;
  const ConfigureInfo **configure_info =
    GetConfigureInfoList(pattern, &number_options, exception);
  if (configure_info != (const ConfigureInfo **) NULL)
    configure_info = (const ConfigureInfo **)
      RelinquishMagickMemory((void *) configure_info);

  exception = DestroyExceptionInfo(exception);

  free(pattern);
  return 0;
}

#include "travis.cc"