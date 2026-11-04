#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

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
  // Keep the reference harness's size guard and byte-to-API mapping exactly:
  // the PoC bytes are handed to open_buffer unmodified, no prefix consumed.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Exploration around the anchor: drive the same parsed state through every
  // interpolation mode individually, each on a fresh processing pass, so the
  // big-endian (MM) IFD-parse path and the strip/tile/colormap readers get
  // exercised regardless of which mode the fuzzer's mutation steers into.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  // NOTE: the reference harness iterates `sizeof(options)` (== bytes, 28),
  // walking past the array; preserve that generic driving but stay in-bounds
  // for the valid entries and additionally probe metadata-bearing calls.
  const int n = static_cast<int>(sizeof(options) / sizeof(options[0]));
  for (int i = 0; i < n; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Force the postprocessed image out as well; this re-reads image
    // geometry/strip/tile derived counts from the parsed IFD.
    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&result);
    if (img) {
      LibRaw::dcraw_clear_mem(img);
    }

    libraw_processed_image_t* thumb = lib_raw.dcraw_make_mem_thumb(&result);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  return 0;
}