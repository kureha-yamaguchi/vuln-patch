#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the same bounds / byte-to-API mapping as the reference harness so the
  // recorded PoC stays a valid seed.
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

  // Explore around the anchor: drive the already-parsed state through the
  // various interpolation / processing modes, plus a few sibling entry points
  // the reference harness never exercises.
  const InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                          Dcb,    Dht, AhdModified};

  // Use a single byte of the payload (if present) to pick a starting mode so the
  // fuzzer can steer which code path is hit first.
  size_t start = 0;
  if (size > 0) {
    start = data[size - 1] % (sizeof(options) / sizeof(options[0]));
  }

  const size_t count = sizeof(options) / sizeof(options[0]);
  for (size_t j = 0; j < count; ++j) {
    size_t i = (start + j) % count;

    libraw_output_params_t *params = lib_raw.output_params_ptr();
    if (params) {
      params->user_qual = static_cast<int>(options[i]);
    }

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Sibling entry points that consume the same processed image state.
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&result);
    if (img) {
      LibRaw::dcraw_clear_mem(img);
    }

    libraw_processed_image_t *thumb = lib_raw.dcraw_make_mem_thumb(&result);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // Also exercise the thumbnail unpack path, which parses its own offsets from
  // the same buffer.
  lib_raw.unpack_thumb();

  return 0;
}