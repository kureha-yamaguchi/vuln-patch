#include <cstdint>
#include <Magick++/Blob.h>
#include <Magick++/Image.h>
#include "utils.cc"
#include "encoder_utils.cc"

#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Public MagickCore API for the policy-pattern route (H6).
#include <MagickCore/MagickCore.h>

using namespace MagickCore;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the PoC bytes are the
  // pattern string, passed verbatim (no re-encoding, no length prefix).
  if (size > MagickPathExtent)
    return 0;

  static bool initialized = false;
  if (!initialized) {
    MagickCoreGenesis("/tmp/fuzz", MagickFalse);
    initialized = true;
  }

  // Build a NUL-terminated pattern from the fuzz bytes. The fuzzer owns every
  // byte of the pattern (no clamping of the controlling field).
  char *pattern = (char *) malloc(size + 1);
  if (pattern == (char *) NULL)
    return 0;
  if (size != 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  // ROUTE H6: drive the attacker-influenced pattern directly into the policy
  // pattern-matching path, which calls GlobExpression(p->name, pattern,
  // MagickFalse) over the policy list -- the same unchecked bracket scan.
  ExceptionInfo *exception = AcquireExceptionInfo();

  size_t number_policies = 0;
  const PolicyInfo **policies =
    GetPolicyInfoList(pattern, &number_policies, exception);
  if (policies != (const PolicyInfo **) NULL)
    policies = (const PolicyInfo **) RelinquishMagickMemory((void *) policies);

  // Also exercise the string-list sibling entry point (GetPolicyList), which
  // walks the same glob matching and returns owned strings.
  size_t number_list = 0;
  char **policy_list = GetPolicyList(pattern, &number_list, exception);
  if (policy_list != (char **) NULL)
    {
      for (size_t i = 0; i < number_list; i++)
        if (policy_list[i] != (char *) NULL)
          policy_list[i] = DestroyString(policy_list[i]);
      policy_list = (char **) RelinquishMagickMemory((void *) policy_list);
    }

  exception = DestroyExceptionInfo(exception);

  // Anchor: also drive the same bytes through the recorded LABEL route so the
  // PoC remains a valid seed; on the fixed build this runs after the new route.
  {
    Magick::Image image;
    std::string fileName(reinterpret_cast<const char *>(data), size);
    try {
      image.read(std::string("label:") + fileName);
    }
    catch (Magick::Exception &) {
    }
  }

  free(pattern);
  return 0;
}

#include "travis.cc"