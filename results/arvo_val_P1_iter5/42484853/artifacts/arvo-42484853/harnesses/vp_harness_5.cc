#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H2: drive the same TIFF/DNG parsed state through the decode path.
// Keep the reference harness's byte-to-API mapping EXACTLY for the PoC:
// feed (data, size) verbatim to open_buffer(), then unpack(), then
// dcraw_process() across interpolation modes. The PoC is a classic
// little-endian TIFF ('II*') whose IFD strip-offset/bytecount counts are
// fuzzer-controlled; feeding the raw bytes unchanged reaches the strip
// reader just as the reference harness does.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as reference harness).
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

  // Explore around the anchor: drive the same parsed state through every
  // interpolation mode via the decode entry. Unlike the reference harness,
  // do not bail on the first non-success result -- keep pushing the parsed
  // strip/tile state through the remaining modes so additional count/offset
  // reads in the strip reader are exercised.
  static const int options[] = {0 /*Linear*/, 1 /*Vng*/, 2 /*Ppg*/,
                                3 /*Ahd*/,    4 /*Dcb*/, 11 /*Dht*/,
                                12 /*AhdModified*/};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    lib_raw.dcraw_process();
    // Recycle the processed image buffer between modes but keep the parsed
    // metadata (strip offsets/counts) alive for the next decode pass.
    lib_raw.free_image();
  }

  return 0;
}