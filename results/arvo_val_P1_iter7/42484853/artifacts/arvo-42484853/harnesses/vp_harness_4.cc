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

// H2: big-endian IFD parser (MM\0* branch).
//
// The reference harness feeds (data,size) directly to open_buffer(). The
// recorded PoC is a little-endian TIFF ("II*\0"). To steer the identical
// parse machinery into the big-endian branch, we pass the raw fuzz bytes
// through FIRST (so the PoC seed is honoured byte-for-byte and the fuzzer
// can mutate freely), and ALSO, when the fuzzer produces a payload large
// enough, construct a big-endian ("MM\0*") container around the fuzz bytes
// and drive it through the same open_buffer()/unpack()/dcraw_process()
// chain. The byte-to-API mapping for the primary call is kept exactly as
// the reference harness so the seed still triggers.

static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return;
  }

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

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- Anchor: feed the raw fuzz bytes exactly as the reference harness ---
  // This keeps the recorded PoC (little-endian II*\0) a valid trigger and
  // lets libFuzzer mutate the first two bytes to 'MM' and the magic/offsets
  // into big-endian layout on its own.
  run_pipeline(data, size);

  // --- Explore: build a big-endian (MM\0*) classic-TIFF container around
  //     the fuzz bytes so the big-endian IFD parser branch is exercised
  //     directly, with the fuzzer owning the count/type/value fields. ---
  if (size >= 12) {
    // Big-endian TIFF header + one IFD with fuzzer-controlled entries.
    // Layout:
    //   [0..1]  'MM'
    //   [2..3]  00 2A  (magic 42, big-endian)
    //   [4..7]  IFD offset = 8 (big-endian)
    //   [8..9]  entry count (big-endian, carved from fuzz bytes)
    //   then IFD entries + value area taken from the fuzz payload.
    //
    // We splice the fixed big-endian header in front and let the remainder
    // of the fuzz input provide the entry count, per-tag type/count fields
    // and value/offset fields (all in big-endian order, as the fuzzer
    // mutates them). Those count/offset fields are the controlling values
    // the H2 branch trusts without bounding against the buffer.

    size_t payload_len = size;            // use all fuzz bytes as IFD body
    size_t total = 8 + payload_len;       // 8-byte header + body
    if (total <= 15000000) {
      uint8_t *be = static_cast<uint8_t *>(malloc(total));
      if (be) {
        be[0] = 'M';
        be[1] = 'M';
        be[2] = 0x00;
        be[3] = 0x2A;            // magic 42
        // IFD offset = 8, big-endian
        be[4] = 0x00;
        be[5] = 0x00;
        be[6] = 0x00;
        be[7] = 0x08;
        // Body: raw fuzz bytes. Byte [8..9] become the big-endian entry
        // count, following bytes become entries (type/count/value), all
        // owned by the fuzzer so the count/offset fields are unclamped.
        memcpy(be + 8, data, payload_len);

        run_pipeline(be, total);
        free(be);
      }
    }
  }

  return 0;
}