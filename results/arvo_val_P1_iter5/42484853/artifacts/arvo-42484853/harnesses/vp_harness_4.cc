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

// H2: strip-offset / strip-bytecount reader in the TIFF parse path.
//
// We keep the reference harness's byte-to-API mapping EXACTLY: the raw
// (data, size) buffer is handed to open_buffer() unchanged, then unpack()
// and dcraw_process() drive the parsed state deeper. This is what makes the
// recorded PoC a valid seed. We diverge by exercising additional decode
// entry points around the same parsed state so the fuzzer can reach the
// strip-offset/bytecount array reads through more routes.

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

  // Same mapping as the reference harness: raw bytes straight to open_buffer.
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() walks the IFD and reads the strip offset / bytecount arrays.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Also exercise the thumbnail unpack path, which re-reads IFD strip
  // offsets/bytecounts via the same fetch helpers but through a different
  // entry point than the main image unpack.
  lib_raw.unpack_thumb();

  // Drive the decode options exactly as the reference harness, but iterate
  // over the actual option count (the reference used sizeof(array) which is
  // a bug; here we cover every mode so each can touch the parsed arrays).
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};
  const int num_options =
      static_cast<int>(sizeof(options) / sizeof(options[0]));

  for (int i = 0; i < num_options; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }
  }

  return 0;
}