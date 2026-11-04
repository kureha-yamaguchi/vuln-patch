#include <cstdint>

#include <Magick++/Blob.h>
#include <Magick++/Image.h>

#include "utils.cc"
#include "encoder_utils.cc"

// Reach into MagickCore's public policy list API, a GlobExpression caller
// (H6) that is NOT exercised by any accepted harness. Its declaration lives
// in the MagickCore policy header pulled in via Magick++ core includes.
#include <MagickCore/MagickCore.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's bytes-to-string mapping: the fuzzer owns the
  // whole pattern string, no length prefix, no re-encoding. This is the field
  // that flows straight into GlobExpression(p->name, pattern, MagickFalse).
  if (size > MagickPathExtent)
    return 0;

  // Initialize the library exactly once, same as the reference target does
  // internally. We mirror that by ensuring Magick++ is up via a throwaway
  // Image construction on first call (triggers InitializeMagick / genesis).
  static bool initialized = false;
  if (!initialized) {
    // Constructing a Magick::Image forces MagickCore genesis + policy cache
    // load, so the policy_cache linked list that GetPolicyInfoList iterates
    // is populated before we query it.
    try {
      Magick::Image warmup;
    } catch (Magick::Exception &) {
    }
    initialized = true;
  }

  // Build the NUL-terminated pattern straight from the fuzz bytes. GlobExpression
  // indexes this buffer; a truncated/multibyte-overrunning bracket group
  // ("...[*\xf7...]") is what violates the in-bounds assumption during the
  // bracket-class scan. We give libFuzzer the whole range unclamped.
  char *pattern = (char *) malloc(size + 1);
  if (pattern == NULL)
    return 0;
  if (size > 0)
    memcpy(pattern, data, size);
  pattern[size] = '\0';

  ExceptionInfo *exception = AcquireExceptionInfo();

  // NEW ROUTE: drive the attacker-controlled pattern directly into the policy
  // GlobExpression caller. On the vulnerable build this reaches the same
  // unchecked bracket scan (-> GetUTFCode / __tolower_l) via GetPolicyInfoList
  // instead of the LABEL/property path, so its crash stack enters the region
  // through a function no accepted harness touches.
  size_t number_policies = 0;
  const PolicyInfo **policies = GetPolicyInfoList(pattern, &number_policies,
    exception);

  // Also exercise the string-list sibling that walks the same cache with the
  // same glob, giving the fuzzer a second entry past the anchored call on the
  // fixed build.
  size_t number_list = 0;
  char **policy_list = GetPolicyList(pattern, &number_list, exception);

  // Clean up only what we own (the returned lists and our pattern/exception);
  // never free library-owned PolicyInfo entries themselves.
  if (policies != (const PolicyInfo **) NULL)
    policies = (const PolicyInfo **) RelinquishMagickMemory((void *) policies);
  if (policy_list != (char **) NULL) {
    for (size_t i = 0; i < number_list; i++)
      if (policy_list[i] != (char *) NULL)
        policy_list[i] = DestroyString(policy_list[i]);
    policy_list = (char **) RelinquishMagickMemory((void *) policy_list);
  }

  exception = DestroyExceptionInfo(exception);
  free(pattern);
  return 0;
}

#include "travis.cc"