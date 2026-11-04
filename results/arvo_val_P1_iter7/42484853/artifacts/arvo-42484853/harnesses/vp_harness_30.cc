/*  Copyright 2020 Google Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H4: strip offset/count array reader (StripOffsets/StripByteCounts handling).
//
// The PoC is a TIFF-dialect raw file (starts with "II*\0", classic little-endian
// TIFF). LibRaw's TIFF parser trusts count/offset fields in IFD entries and the
// strip offset/byte-count arrays without bounding them against the mapped file.
//
// To keep the recorded PoC a valid seed we must feed (data, size) to
// open_buffer() exactly as the reference harness does (no prefix consumed, no
// re-encoding). We then diverge from the reference harness by driving the same
// parsed state through a DIFFERENT set of public API calls that force the strip
// decode path: adjust_sizes_info_only(), unpack() with a raw copy mode, and the
// raw2image / dcraw_process route, so the strip array readers run on the fuzzed
// container.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (match reference harness bound).
  if (size > 15000000) {
    return 0;
  }
  if (size == 0) {
    return 0;
  }

  LibRaw lib_raw;

  // Feed the PoC bytes to the API EXACTLY as the reference harness does.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route #1: query size info before unpacking. This exercises the
  // sizing/dimension computation that strip-array length derivation depends on,
  // which the accepted harnesses only reach after unpack().
  lib_raw.adjust_sizes_info_only();

  // Toggle output params that steer the raw-copy / strip-read path. Give the
  // fuzzer control over a couple of decode-steering fields via the input bytes,
  // without clamping them to "safe" values.
  if (size >= 4) {
    libraw_output_params_t *p = lib_raw.output_params_ptr();
    if (p) {
      // use_camera_wb / half_size / four_color_rgb toggles change which decode
      // branch (and thus which strip reader) runs.
      p->half_size = (data[0] & 1);
      p->use_camera_wb = (data[1] & 1);
      p->four_color_rgb = (data[2] & 1);
      p->user_flip = (data[3] & 3);
    }
  }

  // Now drive the strip decode: unpack() reads StripOffsets/StripByteCounts
  // arrays and copies the referenced strip data. This is the H4 site.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route #2: raw2image reconstructs the image from the unpacked raw data,
  // re-walking per-strip geometry. Not called by the accepted harnesses.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    // Still attempt the processing path below; raw2image failure does not
    // preclude dcraw_process exercising other strip readers.
    return 0;
  }

  // Finally run the full processing pipeline to reach any remaining
  // strip/tile-indexed consumers of the parsed arrays.
  lib_raw.dcraw_process();

  return 0;
}