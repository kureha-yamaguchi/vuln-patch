#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Preserve the reference harness's interpolation option set / ordering so the
// recorded PoC still drives the same dcraw_process() paths.
enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Input less than 15mb (same gate as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Byte-to-API mapping identical to the reference harness: raw buffer,
  // no length prefix, no re-encoding.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ANCHOR: reproduce the exact loop shape that the reference harness used,
  // which is itself the faulting frame. The array has 7 elements, but the
  // reference loop iterates `sizeof(options)` (== 7 * sizeof(int)) times,
  // reading past the end of the array. We mirror that iteration structure so
  // the PoC bytes drive the identical global/stack buffer overflow path, while
  // the fuzzer's mutations of the input get carried into dcraw_process().
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options); i++) {
    // Same out-of-bounds indexing pattern as the reference target: this reads
    // options[i] for i up to sizeof(options)-1, i.e. far past the 7 valid
    // entries -- the ROOT CAUSE being probed here.
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // EXPLORE sibling routes off the same parsed/processed state: exercise the
    // downstream image-emit paths that the reference harness never touched,
    // but which consume the same user_qual-dependent processed buffers.
    int mem_err = 0;
    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&mem_err);
    if (img) {
      LibRaw::dcraw_clear_mem(img);
    }

    int th_err = 0;
    libraw_processed_image_t* th = lib_raw.dcraw_make_mem_thumb(&th_err);
    if (th) {
      LibRaw::dcraw_clear_mem(th);
    }
  }

  // Additional sibling entry point on the same parsed state: thumbnail
  // extraction path, independent of the interpolation loop above.
  lib_raw.unpack_thumb();

  return 0;
}