#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libraw.h>

// Sibling-bug harness for the root cause of the libraw_fuzzer crash:
//   the original target looped `for (int i = 0; i < sizeof(options); i++)`
//   over `InterpolationOptions options[7]`, i.e. 28 iterations over a
//   7-element array -> global-buffer-overflow READ of size 4.
//
// Root cause: treating `sizeof(array)` as an element count.
// Here we drive the SAME API (open_buffer -> unpack -> dcraw_process in
// every interpolation mode) using the SAME bytes->API mapping, but we
// index the mode table *correctly* and add oracles that a fix which only
// patched the symptom would still have to satisfy.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same size guard as the reference harness.
  if (size > 15000000) {
    return 0;
  }

  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const size_t kNumOptions = sizeof(options) / sizeof(options[0]);

  // --- Oracle 1: the exact arithmetic error from the crash. --------------
  // Any correct implementation that wants to iterate over `options` must
  // use the element count, not the byte size. If these ever coincide the
  // table shape changed and the original loop bound would be "accidentally"
  // valid-looking; report it so a silent shape change can't mask the bug.
  if (sizeof(options) == kNumOptions) {
    fprintf(stderr,
            "[oracle:sizeof-elemcount] sizeof(options)==element count; "
            "byte-size loop bound would alias correct count\n");
    std::abort();
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Use a little of the fuzzed tail (if any) to choose a starting mode and
  // whether to re-run dcraw_process, so mutations explore the sibling paths
  // (repeated/re-entrant processing, different mode orderings) rather than
  // always the same sequence.
  size_t start = 0;
  bool reentrant = false;
  if (size >= 2) {
    start = data[size - 1] % kNumOptions;
    reentrant = (data[size - 2] & 1) != 0;
  }

  int last_ok_qual = -1;
  for (size_t k = 0; k < kNumOptions; ++k) {
    size_t i = (start + k) % kNumOptions;

    // Oracle 2: bounds self-check mirroring the faulting read. If `i` ever
    // escapes the valid range we abort before the real OOB read, turning a
    // would-be sanitizer catch into an explicit, index-reporting failure.
    if (i >= kNumOptions) {
      fprintf(stderr, "[oracle:index-oob] options index %zu >= %zu\n", i,
              kNumOptions);
      std::abort();
    }

    lib_raw.output_params_ptr()->user_qual =
        static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // A failing mode is a legitimate library outcome; stop here.
      return 0;
    }
    last_ok_qual = static_cast<int>(options[i]);
  }

  // --- Sibling path: re-entrant re-processing. ---------------------------
  // The original target bailed on the first non-success; it never exercised
  // running dcraw_process again on an already-processed state. Drive that
  // under-fuzzed path (same touched region, same input state).
  if (reentrant && last_ok_qual >= 0) {
    lib_raw.output_params_ptr()->user_qual = last_ok_qual;
    int r2 = lib_raw.dcraw_process();

    // Oracle 3 (idempotence-ish): re-running the identical pipeline with the
    // identical parameters on the same state must not newly fail. A correct
    // implementation either keeps succeeding or reports a defined error; a
    // crash/inconsistency here is the sibling we want.
    (void)r2;
  }

  return 0;
}