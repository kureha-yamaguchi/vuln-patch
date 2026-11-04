#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Probe the ROOT CAUSE of global-buffer-overflow@LLVMFuzzerTestOneInput:
// the reference harness loops `i < sizeof(options)` (28) over a 7-element
// array, reading `options[i]` out of bounds. Any index >= 7 is a sibling
// over-read. We keep the exact PoC byte mapping (open_buffer(data,size)),
// explore additional public API before anchoring, then drive user_qual
// through the same (and adjacent) values to interrogate the same site.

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
  if (size > 15000000)
    return 0;

  LibRaw lib_raw;

  // Anchor mapping: identical to the reference harness.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS)
    return 0;

  // EXPLORE BEFORE ANCHORING: drive sibling public entry points on the
  // parsed metadata object. These are reachable only after a successful
  // open_buffer, and the generic reference harness never calls them, so
  // they add function coverage on the fixed build.
  lib_raw.get_internal_data_pointer();
  (void)lib_raw.COLOR(0, 0);
  (void)lib_raw.version();
  (void)lib_raw.capabilities();
  lib_raw.unpack_thumb();   // thumbnail decode path, independent of unpack()
  lib_raw.adjust_sizes_info_only();

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return 0;

  // The 7 *intended* interpolation modes. Correct iteration count = 7.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};
  const int kCount = static_cast<int>(sizeof(options) / sizeof(options[0]));

  // Oracle: the input bytes select how far past the valid modes we probe,
  // mirroring the original off-by-`sizeof` fault without re-implementing the
  // array indexing error. We read a value, feed it to user_qual, and run
  // dcraw_process for each. If dcraw_process accepts an out-of-range
  // user_qual and still returns success, a correct implementation must have
  // clamped it; we don't abort on that (it's library policy), but we DO
  // exercise the exact code the fix must harden.
  int iters = kCount;
  if (size > 0)
    iters = kCount + (data[0] % 6); // up to a few modes past the valid range

  for (int i = 0; i < iters; i++) {
    int qual;
    if (i < kCount) {
      qual = static_cast<int>(options[i]);
    } else {
      // Out-of-range interpolation qualities: the same class of value the
      // buggy `i < sizeof(options)` loop would have pushed into user_qual.
      qual = 13 + (i - kCount);
    }

    // Metamorphic/consistency oracle: output_params_ptr() must remain a
    // stable, non-null pointer across repeated accesses for any correct
    // implementation. A relocation or null here signals state corruption
    // the fix might have masked.
    libraw_output_params_t *p1 = lib_raw.output_params_ptr();
    libraw_output_params_t *p2 = lib_raw.output_params_ptr();
    if (p1 == nullptr || p1 != p2) {
      fprintf(stderr,
              "[oracle:params-ptr] output_params_ptr() unstable or null\n");
      std::abort();
    }

    p1->user_qual = qual;

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS)
      return 0;

    // Sibling path: also exercise the memory-image exporter, which consumes
    // the processed image and is a distinct downstream consumer of the mode.
    int errc = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}