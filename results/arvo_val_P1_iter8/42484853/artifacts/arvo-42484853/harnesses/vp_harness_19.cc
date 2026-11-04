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

// Run the reference harness's exact flow over a buffer, preserving its
// byte-to-API mapping so the recorded PoC remains a valid seed.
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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  // NOTE: deliberately mirroring the reference harness's loop bound
  // (sizeof(options)) exactly; that is part of the PoC's path.
  for (int i = 0; i < (int)sizeof(options); i++) {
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

  // Anchor: feed the fuzz bytes to the decoder EXACTLY as the reference
  // harness does. This keeps the recorded little-endian (II) PoC a valid,
  // crashing seed and drives the primary TIFF-parse path.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // Explore (H2): big-endian MM dialect. Many RAW formats are TIFF
  // containers; if the little-endian parse path is hardened but the
  // byte-swapping MM branch repeats the same unchecked count/offset reads,
  // this flips the container into the big-endian decode path.
  //
  // We build the variant in-harness: emit a fixed MM header and splice the
  // fuzz bytes into the fields after the magic/version/IFD-offset, letting
  // the fuzzer own the (now big-endian) entry count and entry fields.
  if (size >= 8) {
    std::string mm;
    mm.reserve(size);
    // Byte-order mark: 'MM' (big-endian).
    mm.push_back('M');
    mm.push_back('M');
    // Version 42, big-endian.
    mm.push_back('\x00');
    mm.push_back('\x2a');
    // 4-byte big-endian offset to the first IFD. Carve it from the fuzz
    // bytes so libFuzzer can steer the offset outside the buffer.
    mm.push_back((char)data[4]);
    mm.push_back((char)data[5]);
    mm.push_back((char)data[6]);
    mm.push_back((char)data[7]);
    // Remainder: the original payload (IFD entry count + entries + data),
    // interpreted big-endian by the MM decode branch.
    mm.append(reinterpret_cast<const char *>(data + 8), size - 8);

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  // Explore: also present the raw fuzz bytes with a forced big-endian magic
  // overlaid on the first two bytes only, keeping everything else intact.
  // A second route into the MM branch where the version/offset fields come
  // straight from the (mutated) PoC rather than the fixed header above.
  if (size >= 4) {
    std::string mm2(reinterpret_cast<const char *>(data), size);
    mm2[0] = 'M';
    mm2[1] = 'M';
    mm2[2] = '\x00';
    mm2[3] = '\x2a';
    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(mm2.data()), mm2.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}