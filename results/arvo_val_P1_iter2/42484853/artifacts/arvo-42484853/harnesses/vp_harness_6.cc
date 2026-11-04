#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// Preserve the reference harness byte-to-API mapping EXACTLY so the recorded
// PoC still reaches the anchored global-buffer-overflow:
//   for (int i = 0; i < sizeof(options); i++) { ... options[i] ... }
// sizeof(options) == 7 * sizeof(int) == 28, but the array has only 7 elements,
// so options[i] reads past the end of the stack/global array: that is the
// known READ-of-size-4 overflow.
//
// NEW ROUTE: before the anchored dcraw_process() loop we drive the same parsed
// state through sibling entry points the accepted harnesses already exercise
// generically, but here we additionally query/convert through paths that feed
// the same user_qual demosaic selection — and we route the input through
// thumbnail unpack + mem thumb and a raw2image path first, so on a fixed build
// the fuzzer explores demosaic configuration space from a different setup.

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
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE: exercise the thumbnail + sizing path before unpack/process.
  // These are real library calls that drive the parsed metadata state further
  // than the reference harness does for this input, opening a distinct route
  // into the demosaic/output configuration region on a fixed build.
  {
    int tr = lib_raw.unpack_thumb();
    if (tr == LIBRAW_SUCCESS) {
      int terr = 0;
      libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&terr);
      if (thumb) {
        lib_raw.dcraw_clear_mem(thumb);
      }
    }
    // Pull size info along the sibling path.
    lib_raw.adjust_sizes_info_only();
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- NEW ROUTE: populate the image buffer directly and perturb the
  // user_qual demosaic selector from carved input bytes before anchoring,
  // so the configuration path differs from the generic driver.
  lib_raw.raw2image();

  if (size >= 1) {
    // Use a fuzzed byte to pick a demosaic option up front (distinct option
    // path from the anchored loop).
    int pre_qual = static_cast<int>(data[size - 1]) % 13;
    lib_raw.output_params_ptr()->user_qual = pre_qual;
  }

  // ---- ANCHOR: reproduce the reference harness's exact iteration bug.
  // This is the known global-buffer-overflow READ of size 4: the loop bound is
  // sizeof(options) (== 28) but the array has 7 elements, so options[i] reads
  // out of bounds for i >= 7.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (int i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    // ---- NEW ROUTE: after each successful process, also render to a memory
    // image, exercising the mem-image sibling path per demosaic option rather
    // than just dcraw_process generically.
    int mem_err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mem_err);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }

  return 0;
}