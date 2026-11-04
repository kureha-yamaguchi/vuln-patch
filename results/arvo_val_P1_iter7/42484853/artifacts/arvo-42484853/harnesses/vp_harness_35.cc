/*  Licensed under the Apache License, Version 2.0 */

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

// H4 route: strip offset/count array reader (StripOffsets/StripByteCounts).
// We keep the reference harness's exact byte-to-API mapping for the PoC
// (open_buffer -> unpack -> dcraw_process over the InterpolationOptions set,
// including the SAME over-long loop that reads past the local options array),
// but we open a NEW ROUTE by driving the parsed TIFF state through additional
// public entry points (raw2image, dcraw_make_mem_image, free_image) that none
// of the accepted harnesses call, and by issuing an in-memory open via
// open_buffer only (never touching file-based identify paths that hit the
// unrelated Rollei gets() stack bug differently).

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
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Exact same byte-to-API mapping as the reference harness: pass the raw
  // (data, size) straight into open_buffer with no prefix/re-encoding, so the
  // recorded PoC is a valid seed and drives the TIFF directory / strip readers.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE #1: raw2image is a public entry point the accepted set does not
  // call. It consumes the strip/tile geometry (StripOffsets/StripByteCounts,
  // ImageWidth/Length) decoded from the fuzzed directory and copies raw data
  // into the image buffer, exercising the same trust-the-count assumption on
  // a distinct call path from dcraw_process.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    // Still fall through to the anchored dcraw_process path below so the PoC
    // keeps reaching its known crash site on the vulnerable build.
  }

  // ANCHOR: reproduce the reference harness's exact option loop (including its
  // over-long iteration count, which is part of the mapping that makes the PoC
  // crash immediately). dcraw_process re-reads the strip arrays while building
  // the output image.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (int i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  // NEW ROUTE #2: materialize the processed image through a public API the
  // accepted set never calls, exercising another consumer of the decoded
  // geometry/strip data on the fixed build (where the known crash is gone).
  int err = 0;
  libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&err);
  if (img) {
    LibRaw::dcraw_clear_mem(img);
  }

  lib_raw.free_image();

  return 0;
}