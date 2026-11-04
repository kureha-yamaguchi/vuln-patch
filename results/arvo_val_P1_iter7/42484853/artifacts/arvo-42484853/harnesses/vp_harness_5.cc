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

// Feed the raw (data,size) to LibRaw exactly as the reference harness does.
// This preserves the recorded PoC's bytes-to-API mapping so the seed still
// triggers the TIFF IFD overflow. The exploration is in driving the same
// parsed state through the big-endian-oriented reparse (sibling H2) and the
// full set of interpolation/process modes the reference harness only loops
// through generically.
static void run_once(const uint8_t *data, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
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

  // --- Anchor: feed the PoC bytes straight through, exactly like the
  //     reference harness. The recorded little-endian TIFF PoC hits here. ---
  run_once(data, size);

  // --- Explore H2: big-endian classic TIFF (MM\0*) variant.
  //     Build a big-endian TIFF container in the harness: force the byte
  //     order mark to 'MM' and the magic to 00 2A (big-endian 42), then let
  //     the fuzzer own the IFD offset, per-tag type/count and value/offset
  //     fields (all in big-endian order) that follow. This steers the parse
  //     into the byte-swapped IFD-reading branch, which makes the identical
  //     trust-the-count-without-bound assumption as the LE path. We only fix
  //     the 4 header bytes and leave everything else (offsets, counts, tag
  //     values) under full fuzzer control, so the stated assumption can be
  //     violated at THIS site rather than re-finding the recorded crash. ---
  if (size >= 8) {
    std::string be(reinterpret_cast<const char *>(data), size);
    be[0] = 'M';   // big-endian byte order mark
    be[1] = 'M';
    be[2] = 0x00;  // magic high byte
    be[3] = 0x2A;  // magic low byte (42), big-endian classic TIFF
    // Leave be[4..7] (IFD offset) and all subsequent per-tag fields as the
    // fuzzer-supplied bytes so count/offset values stay fully controlled.
    run_once(reinterpret_cast<const uint8_t *>(be.data()), be.size());
  }

  // --- Also re-run the raw bytes forced to little-endian classic TIFF so
  //     mutations that corrupt the mark still exercise the LE IFD path that
  //     the PoC used, giving the fuzzer a stable second anchor to mutate. ---
  if (size >= 8) {
    std::string le(reinterpret_cast<const char *>(data), size);
    le[0] = 'I';
    le[1] = 'I';
    le[2] = 0x2A;
    le[3] = 0x00;
    run_once(reinterpret_cast<const uint8_t *>(le.data()), le.size());
  }

  return 0;
}