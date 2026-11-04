#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H3: TIFFFetchNormalTag / BitsPerSample reader.
// Root cause: TIFF parser trusts a count/offset field in an IFD entry and
// indexes into a buffer sized from a different field. Here we drive the raw
// fuzz bytes (same mapping as the reference harness) through open_buffer/unpack
// so the PoC seed reproduces, then explore additional decode entry points /
// option paths that exercise the same tag-reading code.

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
  // Input less than 15mb (same as reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // EXACT same byte-to-API mapping as the reference harness: feed the raw
  // (data, size) buffer directly to open_buffer. This keeps the recorded PoC
  // a valid crashing seed.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route into the touched region: call raw2image + sibling processing
  // entry points not driven the same way by the generic reference harness,
  // so that on the fixed build (where the known crash is gone) the fuzzer
  // explores these paths through the same parsed TIFF state.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}