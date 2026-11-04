/*  Based on Google's libraw_fuzzer.cc (Apache-2.0).
    Sibling-bug harness: drive the same TIFF/RAW parse path through the
    LibRaw decode API, exercising the strip/count IFD reader region.
*/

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

  LibRaw lib_raw;

  // Keep the reference harness's exact byte-to-API mapping for the PoC:
  // feed the raw bytes straight into open_buffer with no prefix/re-encoding.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Exploration: drive the same parsed state through every interpolation
  // mode, re-entering dcraw_process repeatedly so the strip/count-derived
  // arrays get re-read through the decode path on this same container.
  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }
  }

  return 0;
}