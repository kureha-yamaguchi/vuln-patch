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

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// H2: drive the SAME raw bytes into the SAME decode API the reference
// harness uses (open_buffer / unpack / dcraw_process). The PoC is a TIFF
// container; LibRaw's TIFF parser handles both II (little-endian) and MM
// (big-endian) via the same ifd-parsing code path. To steer mutations
// toward the big-endian (MM) branch while still feeding the PoC bytes
// unmodified on the very first input, we feed the raw (data, size) exactly
// as the reference harness does, and ALSO feed a second pass with the
// byte-order mark flipped to MM so the big-endian decode branch is
// exercised with the same fuzzer-owned count/offset fields.

static int run_decode(const uint8_t *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // --- Anchor: feed the raw PoC bytes exactly as the reference harness ---
  try {
    run_decode(data, size);
  } catch (...) {
    return 0;
  }

  // --- Explore H2: big-endian (MM) decode branch ---------------------
  // Build a copy whose byte-order mark is forced to big-endian "MM" and
  // whose version word is the big-endian 0x002A, so the parser takes the
  // MM branch. The remaining header/IFD fields (entry count, per-tag
  // count/type/offset) stay fuzzer-owned so libFuzzer can drive the
  // unchecked 4-byte read on the big-endian path.
  if (size >= 8) {
    try {
      std::string be(reinterpret_cast<const char *>(data), size);

      // Force big-endian TIFF magic: "MM" 0x00 0x2A
      be[0] = 'M';
      be[1] = 'M';
      be[2] = 0x00;
      be[3] = 0x2A;

      // The PoC's little-endian 4-byte IFD offset at [4..7] must be
      // re-expressed big-endian so the MM parser follows it to the same
      // (fuzzer-controlled) directory. Byte-swap the 32-bit word in place.
      unsigned char b4 = (unsigned char)be[4];
      unsigned char b5 = (unsigned char)be[5];
      unsigned char b6 = (unsigned char)be[6];
      unsigned char b7 = (unsigned char)be[7];
      be[4] = (char)b7;
      be[5] = (char)b6;
      be[6] = (char)b5;
      be[7] = (char)b4;

      run_decode(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}