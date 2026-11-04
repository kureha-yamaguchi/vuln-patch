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

  // ---- Anchor: exact reference byte-to-API mapping. ----
  // The recorded PoC is itself a valid little-endian ("II") TIFF; feeding
  // (data, size) verbatim keeps it a valid seed that reproduces the crash.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // ---- Explore H2: big-endian ("MM") TIFF decode path. ----
  // Rewrite the raw fuzz bytes into an MM-flavoured TIFF so the parser takes
  // the byte-swapping branch, then drive the same pipeline. The fuzzer owns
  // the (now big-endian) IFD entry count / entry fields; we do not clamp them.
  //
  // We only attempt this if the buffer looks like a TIFF header so we don't
  // waste cycles, but we leave all count/offset fields fully fuzzer-controlled.
  if (size >= 8) {
    // Make a mutable copy so we can flip the byte-order mark and swap the
    // 16-bit / 32-bit header fields into big-endian form without touching
    // the primary (anchor) call above.
    uint8_t *mm = reinterpret_cast<uint8_t *>(malloc(size));
    if (mm) {
      memcpy(mm, data, size);

      // Detect current byte order from the original bytes.
      bool is_le = (data[0] == 0x49 && data[1] == 0x49); // "II"
      bool is_be = (data[0] == 0x4D && data[1] == 0x4D); // "MM"

      if (is_le || is_be) {
        // Force big-endian magic: 'M' 'M' 0x00 0x2A
        mm[0] = 0x4D;
        mm[1] = 0x4D;
        mm[2] = 0x00;
        mm[3] = 0x2A;

        // The next 4 bytes are the IFD offset. If the source was little
        // endian, byte-swap the 32-bit IFD offset so it still points at the
        // same directory but is now read through the big-endian path.
        if (is_le && size >= 8) {
          uint8_t t;
          t = mm[4]; mm[4] = mm[7]; mm[7] = t;
          t = mm[5]; mm[5] = mm[6]; mm[6] = t;
        }

        // Read (big-endian) IFD offset.
        uint32_t ifd_off = (static_cast<uint32_t>(mm[4]) << 24) |
                           (static_cast<uint32_t>(mm[5]) << 16) |
                           (static_cast<uint32_t>(mm[6]) << 8) |
                           (static_cast<uint32_t>(mm[7]));

        // If the source was little-endian, byte-swap the entry count and each
        // 12-byte entry's tag/type/count/value fields so they read correctly
        // (and dangerously) through the big-endian decoder. We deliberately
        // leave the entry-count value fuzzer-controlled.
        if (is_le && ifd_off + 2 <= size) {
          // entry count : 2 bytes
          uint8_t c;
          c = mm[ifd_off]; mm[ifd_off] = mm[ifd_off + 1]; mm[ifd_off + 1] = c;

          uint32_t count = (static_cast<uint32_t>(mm[ifd_off]) << 8) |
                           (static_cast<uint32_t>(mm[ifd_off + 1]));

          size_t p = ifd_off + 2;
          for (uint32_t e = 0; e < count; e++) {
            if (p + 12 > size) break;
            // tag (2 bytes)
            c = mm[p]; mm[p] = mm[p + 1]; mm[p + 1] = c;
            // type (2 bytes)
            c = mm[p + 2]; mm[p + 2] = mm[p + 3]; mm[p + 3] = c;
            // count (4 bytes)
            uint8_t t;
            t = mm[p + 4]; mm[p + 4] = mm[p + 7]; mm[p + 7] = t;
            t = mm[p + 5]; mm[p + 5] = mm[p + 6]; mm[p + 6] = t;
            // value/offset (4 bytes)
            t = mm[p + 8]; mm[p + 8] = mm[p + 11]; mm[p + 11] = t;
            t = mm[p + 9]; mm[p + 9] = mm[p + 10]; mm[p + 10] = t;
            p += 12;
          }
        }

        try {
          run_pipeline(mm, size);
        } catch (...) {
          // fall through to free
        }
      }

      free(mm);
    }
  }

  return 0;
}