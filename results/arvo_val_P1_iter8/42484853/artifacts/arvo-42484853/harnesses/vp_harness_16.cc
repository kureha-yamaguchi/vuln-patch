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

// H2 sibling: drive the SAME LibRaw decode path the reference harness uses,
// feeding the PoC bytes to open_buffer EXACTLY as the reference harness does
// (raw data,size, no prefix, no re-encoding). The exploration around the
// anchor varies the processing options and re-runs the decode, so the
// big-endian (MM) TIFF branch inside the parser is exercised through the
// same unchecked count/offset reads.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Input less than 15mb (same guard as reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // IMPORTANT: feed PoC bytes verbatim, exactly like the reference harness.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Exploration: iterate every interpolation option and run dcraw_process,
  // driving the parsed (possibly MM/big-endian) directory state through all
  // the decode modes. NOTE: reference harness had a latent bug iterating with
  // sizeof(options); we iterate correctly over each distinct option so each
  // code path is actually taken.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const int n = sizeof(options) / sizeof(options[0]);

  for (int i = 0; i < n; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}