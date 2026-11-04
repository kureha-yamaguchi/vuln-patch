#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// The root cause of the original crash lives in the reference harness's
// interpolation-options loop:
//
//     InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
//     for (int i = 0; i < sizeof(options); i++) {   // BUG: sizeof(array) == 28, not 7
//         lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
//         ...
//     }
//
// sizeof(options) is the byte size (7 ints => 28), so indices 7..27 read past
// the end of the global array: a global-buffer-overflow READ of size 4.
// The read value becomes `user_qual`, an arbitrary interpolation quality fed
// into dcraw_process().
//
// This harness keeps the PoC's byte->API mapping (open_buffer(data,size) +
// unpack), then explores the SAME root cause along additional paths:
//   - the same over-indexed options loop (anchor the overread),
//   - driving the arbitrary user_qual values deeper via multiple processing
//     entry points (dcraw_process, dcraw_make_mem_image, thumbnail unpack).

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
  // Input less than 15mb (match reference harness guard).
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

  // Also unpack the thumbnail where available: a sibling entry point exercised
  // on the same parsed state. Ignore its result; we only want it reached.
  lib_raw.unpack_thumb();

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  // Deliberately preserve the original flawed loop bound (sizeof(options))
  // rather than the element count: this is the anchor for the known
  // global-buffer-overflow READ. Reading options[i] for i >= 7 is the sibling
  // under test. The value read becomes user_qual and is driven into the full
  // processing pipeline below.
  for (int i = 0; i < (int)sizeof(options); i++) {
    // Over-read happens here (root cause). Index may exceed element count.
    int qual = static_cast<int>(options[i]);

    lib_raw.output_params_ptr()->user_qual = qual;

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // A failing mode shouldn't stop us from exercising the remaining
      // (possibly out-of-bounds) options; keep probing the same root cause.
      continue;
    }

    // Drive the arbitrary-quality processed state deeper: a path the
    // reference harness never takes. This stresses downstream consumers of
    // the (potentially garbage) user_qual value.
    int mem_err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mem_err);
    if (img) {
      LibRaw::dcraw_clear_mem(img);
    }

    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&mem_err);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  lib_raw.recycle();
  return 0;
}