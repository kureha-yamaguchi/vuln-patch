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

// Run the full reference pipeline on a buffer, exactly the way the
// reference harness does: open_buffer -> unpack -> dcraw_process over
// every interpolation mode.  This is the byte-to-API mapping the PoC
// was shaped for, kept verbatim so the recorded seed still triggers.
static void run_pipeline(const uint8_t *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const size_t num_options = sizeof(options) / sizeof(options[0]);

  for (size_t i = 0; i < num_options; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR ----
  // Feed the raw bytes straight to the decoder, byte-for-byte the way the
  // reference harness does.  The recorded PoC (an II / little-endian TIFF)
  // reaches the unchecked count/offset read through this path unchanged.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE (H2: big-endian MM TIFF) ----
  // Re-use the SAME fuzz bytes, but splice them behind a fixed big-endian
  // TIFF header so the parser takes the MM / byte-swapping decode branch.
  // The fuzzer owns the big-endian IFD entry count and the per-entry
  // count/type/offset fields that drive the unchecked 4-byte read, so we
  // do NOT clamp them to safe values.  We only overwrite the first 8 bytes
  // (magic + first-IFD offset); everything after byte 8 is the fuzzer's
  // own data, which lets libFuzzer mutate the controlling fields freely.
  if (size >= 8) {
    std::string mm;
    mm.assign(reinterpret_cast<const char *>(data), size);

    // Big-endian TIFF signature: 'MM' 0x00 0x2A
    mm[0] = 0x4D;  // 'M'
    mm[1] = 0x4D;  // 'M'
    mm[2] = 0x00;
    mm[3] = 0x2A;

    // Big-endian 4-byte offset to the first IFD = 8 (immediately follows
    // the header).  The IFD entry count and entries then come straight
    // from the fuzz bytes at offset 8 onward, interpreted big-endian.
    mm[4] = 0x00;
    mm[5] = 0x00;
    mm[6] = 0x00;
    mm[7] = 0x08;

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}