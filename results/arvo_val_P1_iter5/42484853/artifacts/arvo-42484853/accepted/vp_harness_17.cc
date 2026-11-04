/*  Harness for H3: TIFFFetchNormalTag / BitsPerSample reader route.
    Feeds the raw fuzz bytes to LibRaw::open_buffer exactly like the
    reference harness (so the recorded PoC remains a valid seed), then
    drives the same parsed state through additional/different API calls
    to open new routes into the TIFF IFD-tag parsing region.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Feed the raw bytes to open_buffer EXACTLY as the reference harness does:
  // no re-encoding, no length prefix, no consumed bytes. This keeps the
  // recorded PoC a valid crashing seed and drives the TIFF IFD parser
  // (where the unchecked BitsPerSample / SamplesPerPixel count is read).
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route #1: query size/metadata info derived from the parsed IFD tags
  // (SamplesPerPixel, BitsPerSample, ImageWidth/Length) before unpack.
  // adjust_sizes_info_only is a different public entry point that also
  // consumes the trusted count/offset fields.
  lib_raw.adjust_sizes_info_only();

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route #2: raw2image converts the raw buffer using the per-sample
  // metadata (colors/BitsPerSample) parsed from the IFD. This exercises
  // code paths that trust the SamplesPerPixel-vs-BitsPerSample relation
  // which the accepted dcraw_process-only harnesses reach differently.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route #3: run a couple of interpolation modes via dcraw_process,
  // which further consumes the parsed color/sample metadata.
  int quals[] = {0 /*Linear*/, 3 /*AHD*/};
  for (int i = 0; i < 2; i++) {
    lib_raw.output_params_ptr()->user_qual = quals[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }
  }

  return 0;
}