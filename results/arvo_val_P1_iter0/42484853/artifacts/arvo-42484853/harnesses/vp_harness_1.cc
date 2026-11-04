#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// The original crash: the reference harness looped with `sizeof(options)`
// (28) as the bound over a 7-int array, reading past the end of a global
// array -> global-buffer-overflow READ of size 4.
//
// Root cause: driving dcraw_process() / the interpolation pipeline with an
// unconstrained / out-of-range user_qual value, iterated many times over the
// same parsed state.  Siblings live in the same code region: any user_qual
// value (including out-of-range ones) fed into dcraw_process, plus the sibling
// post-processing entry points that consume the same parsed state.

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
  // Same size guard and bytes->API mapping as the reference harness so the
  // recorded PoC remains a valid seed.
  if (size > 15000000) {
    return 0;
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

  // Candidate interpolation modes, including the valid set the original loop
  // iterated over. We additionally let the fuzzed input select arbitrary
  // (possibly out-of-range) user_qual values to probe sibling paths in the
  // interpolation dispatch that assume a bounded quality value.
  static const int kOptions[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  static const size_t kNumOptions = sizeof(kOptions) / sizeof(kOptions[0]);

  // Derive a small, bounded set of quality values to exercise from the input
  // tail, so mutations vary which code paths we reach without re-encoding the
  // parsed image data.
  const size_t kMaxIters = 8;
  for (size_t i = 0; i < kMaxIters; ++i) {
    int qual;
    if (i < kNumOptions) {
      // Anchor: exercise every genuine interpolation mode, exactly the states
      // the original buggy loop was meant to visit.
      qual = kOptions[i];
    } else {
      // Explore: feed input-derived values (including out-of-range ones) into
      // the same dispatch the crash loop hit.
      size_t idx = i - kNumOptions;
      unsigned char b = (size > idx) ? data[size - 1 - idx] : 0;
      // Map into a range that includes valid modes and a few beyond them.
      qual = static_cast<int>(b % 16);
    }

    LibRaw::libraw_output_params_t *params = lib_raw.output_params_ptr();
    if (!params) {
      break;
    }
    params->user_qual = qual;

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // Processing failed for this mode; try the next one rather than giving
      // up entirely, to keep driving the shared parsed state.
      continue;
    }

    // Sibling entry points that consume the processed state in-memory: these
    // walk the same post-interpolation buffers the crash region produced.
    int mem_err = 0;
    libraw_processed_image_t *img =
        lib_raw.dcraw_make_mem_image(&mem_err);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }

    int thumb_err = 0;
    libraw_processed_image_t *thumb =
        lib_raw.dcraw_make_mem_thumb(&thumb_err);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }

    // Re-run recycle-free: recover state and loop again, exercising repeated /
    // re-entrant processing over the same parsed image.
  }

  return 0;
}