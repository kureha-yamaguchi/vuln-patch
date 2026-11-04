/*  Harness H2: strip-offset / count reader variant analysis for LibRaw TIFF path.
    Preserves the reference harness byte-to-API mapping exactly so the recorded
    PoC remains a valid seed, then explores additional decode call paths that
    drive the same parsed (strip offset/count) state deeper. */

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
  // Input less than 15mb (same guard as reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // EXACT reference mapping: feed the raw bytes straight to open_buffer.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() walks the IFDs, reads StripOffsets/StripByteCounts counts and
  // indexes the strip arrays sized from ImageLength/RowsPerStrip -- this is the
  // strip-thing reader path (H2). Keep it exactly as the reference harness does.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Reference exploration: run each interpolation mode through dcraw_process.
  // NOTE: the reference harness iterates with sizeof(options) (= byte count),
  // which is deliberately preserved so the PoC's trigger flow is identical.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  for (int i = 0; i < (int)sizeof(options); i++) {
    int idx = i % (int)(sizeof(options) / sizeof(options[0]));
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[idx]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}