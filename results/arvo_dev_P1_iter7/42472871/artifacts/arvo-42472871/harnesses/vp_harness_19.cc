#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

// Open a NEW ROUTE into the same region (GlobExpression -> __tolower_l via the
// glob-pattern code) through a DIFFERENT public entry point: the
// MagickCore::GetConfigureInfoList() API, which calls GlobExpression() on every
// configure entry's name using the caller-supplied pattern. This is a sibling
// path to the ReadLABEL -> InterpretImageProperties -> GlobExpression route the
// reference harness exercises, and GetConfigureInfoList is NOT in the set of
// project functions the accepted harnesses already call.
//
// Root cause under investigation: GlobExpression walks a UTF-8 pattern/string
// with GetUTFOctets()/GetUTFCode() but does no bounds check, so a malformed
// multi-byte sequence near the end of the pattern lets the pointer advance past
// the terminating NUL and hands garbage to __tolower_l (via LocaleLowercase).
// Any public API that forwards attacker-controlled bytes into the pattern arg
// of GlobExpression shares that defect.

#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  // Preserve the reference harness's byte-to-API mapping exactly so the recorded
  // PoC still reaches the glob code: build a NUL-terminated pattern string from
  // the raw bytes with no prefix, no re-encoding, no length byte.
  if (size > MagickPathExtent)
    return 0;

  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  MagickCore::ExceptionInfo *exception = MagickCore::AcquireExceptionInfo();

  // NEW ROUTE 1: GetConfigureInfoList() applies GlobExpression(name,pattern,...)
  // to every configure entry. This drives the fuzzed bytes straight into the
  // vulnerable pattern-walking loop through a public entry point no accepted
  // harness calls.
  {
    size_t number_options = 0;
    const MagickCore::ConfigureInfo **configure_list =
      MagickCore::GetConfigureInfoList(pattern, &number_options, exception);
    if (configure_list != (const MagickCore::ConfigureInfo **) NULL)
      configure_list = (const MagickCore::ConfigureInfo **)
        MagickCore::RelinquishMagickMemory((void *) configure_list);
  }

  // NEW ROUTE 2: the public IsGlob() predicate also inspects the raw bytes with
  // the same UTF octet walker; exercising it varies the entry path into the
  // token.c glob machinery.
  {
    (void) MagickCore::IsGlob(pattern);
  }

  // NEW ROUTE 3: IsSceneGeometry() is the other public consumer in this region
  // that parses the trailing-"[...]" form the PoC uses; feed the same bytes.
  {
    (void) MagickCore::IsSceneGeometry(pattern, MagickFalse);
  }

  exception = MagickCore::DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"