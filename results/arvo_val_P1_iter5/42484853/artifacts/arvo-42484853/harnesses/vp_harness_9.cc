/*  libraw_fuzzer.cc — H2 variant-analysis harness

    Anchors on the reference harness's exact byte-to-API mapping:
    the raw (data, size) buffer is handed to LibRaw::open_buffer()
    unchanged, then unpack() + dcraw_process() across the same
    interpolation modes. This is what makes the recorded PoC a valid
    seed (it crashes immediately in the reference target).

    Exploration around the anchor (H2 — TIFFFetchStripThing /
    strip-offset reader): after the generic decode path we drive the
    SAME parsed LibRaw state through the additional metadata / raw2image
    accessors that walk strip offset / byte-count arrays, so the
    unchecked count/offset is dereferenced along paths the reference
    harness never calls.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size guard exactly.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ANCHOR: identical byte-to-API mapping as the reference harness —
  // feed the raw buffer straight to open_buffer with no prefix, no
  // re-encode, no length header. This is what the PoC was shaped for.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() walks the IFD and reads the strip-offset / byte-count
  // arrays (TIFFFetchStripThing); the PoC overflows here.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // EXPLORE (H2): drive the parsed strip metadata through accessors
  // the reference harness does not call. These walk the same
  // count-sized arrays that were populated from the file-supplied
  // strip count, so a mismatched count overruns here as well.
  lib_raw.raw2image();
  lib_raw.adjust_sizes_info_only();

  // Same decode drive as the reference harness, across every
  // interpolation mode (bug: reference loops on sizeof(options), so
  // keep that exact iteration shape so the PoC path is preserved).
  InterpolationOptions options[] = {Linear, Vng, Ppg,        Ahd,
                                    Dcb,    Dht, AhdModified};

  for (int i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}