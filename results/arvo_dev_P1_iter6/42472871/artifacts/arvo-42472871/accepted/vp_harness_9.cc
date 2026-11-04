#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Pull in the MagickCore policy-list API so we can drive GlobExpression via
// GetPolicyInfoList (H6) with an attacker-controlled pattern string.
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

static bool validateFileName(const std::string &fileName)
{
  // Signature: this will most likely cause a timeout.
  if (fileName.find("%#") != -1)
    return false;

  return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Primary anchor: feed the PoC bytes exactly as the reference harness does.
  // This drives ReadImage -> ReadLABELImage -> InterpretImageProperties ->
  // GlobExpression, reproducing the known route so the recorded PoC remains a
  // valid seed.
  fuzzEncoderWithStringFilename("label", data, size, validateFileName);

  // EXPLORATION (H6): drive the SAME fuzz bytes, as a NUL-terminated pattern,
  // directly into GetPolicyInfoList, which calls
  // GlobExpression(p->name, pattern, MagickFalse) over every policy name.
  // This opens a new route into the unchecked bracket-class scan that no
  // accepted harness exercises. The fuzzer owns the pattern entirely.
  if (size <= MagickPathExtent) {
    char *pattern = (char *) malloc(size + 1);
    if (pattern != (char *) NULL) {
      if (size > 0)
        memcpy(pattern, data, size);
      pattern[size] = '\0';

      ExceptionInfo *exception = AcquireExceptionInfo();
      size_t number_policies = 0;
      const PolicyInfo **policies =
        GetPolicyInfoList(pattern, &number_policies, exception);
      if (policies != (const PolicyInfo **) NULL)
        policies = (const PolicyInfo **) RelinquishMagickMemory((void *) policies);
      exception = DestroyExceptionInfo(exception);

      free(pattern);
    }
  }

  return 0;
}

#include "travis.cc"