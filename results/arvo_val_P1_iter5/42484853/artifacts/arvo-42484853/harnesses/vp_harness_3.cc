#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // Keep the reference harness's byte-to-API mapping for the PoC exactly:
  // feed the raw (data, size) to open_buffer, unpack, then dcraw_process.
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

  // Exploration around the anchor: drive the same parsed/unpacked state
  // through each interpolation mode independently so a strip/count mismatch
  // that only manifests under a particular process path still gets exercised.
  // Note the reference harness iterates with `sizeof(options)` (a bug in the
  // original) which over-iterates; we keep behaviour similar but recreate the
  // decoder per mode so one failing mode doesn't short-circuit the rest.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
    int r = lib_raw.dcraw_process();
    if (r != LIBRAW_SUCCESS) {
      // Don't bail the whole input: other modes may still reach the
      // strip-offset / count read along a different code path.
      continue;
    }
    // Force materialisation of the processed image so strip/bytecount arrays
    // are actually walked.
    int errcode = 0;
    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&errcode);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
    libraw_processed_image_t* thumb = lib_raw.dcraw_make_mem_thumb(&errcode);
    if (thumb) {
      lib_raw.dcraw_clear_mem(thumb);
    }
  }

  return 0;
}