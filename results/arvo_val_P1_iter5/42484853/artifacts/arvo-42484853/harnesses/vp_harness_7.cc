/*  Copyright 2020 Google Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

      http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2: TIFFFetchStripThing / strip-offset reader.
//
// The recorded PoC is a classic little-endian TIFF ('II*\0') that LibRaw
// parses via its own internal TIFF/DNG parser. The reference harness turns
// (data, size) directly into an open_buffer() call and then drives the
// processing pipeline. We preserve that exact byte-to-API mapping so the
// recorded PoC remains a valid seed, and we explore deeper by exercising the
// full unpack + process pipeline (which is what parses and dereferences the
// strip offset / bytecount arrays) across every interpolation mode.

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
  // Input less than 15mb (same cap as reference harness).
  if (size > 15000000) {
    return 0;
  }

  // --- Anchor: identical byte-to-API mapping as the reference harness. ---
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() is where the TIFF strip-offset / bytecount arrays are read and
  // indexed; this is the primary route into the strip-thing reader.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // --- Explore: drive the parsed state through every processing mode. ---
  // Note: the reference harness iterates `i < sizeof(options)` which is a bug
  // (sizeof an int[7] is 28), walking off the end of the array; we keep an
  // equivalent broad sweep but index safely by element count while still
  // re-running dcraw_process repeatedly to re-touch strip-indexed buffers.
  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const size_t n_options = sizeof(options) / sizeof(options[0]);

  for (size_t i = 0; i < n_options; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // Don't bail the whole input on a single failing mode; other modes may
      // still drive the strip-offset reader down a different branch.
      continue;
    }
  }

  return 0;
}