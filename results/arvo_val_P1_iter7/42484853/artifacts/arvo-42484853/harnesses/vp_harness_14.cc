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

// H2: big-endian IFD parser (MM\0* branch).
//
// Keep the reference harness's byte-to-API mapping EXACTLY so the recorded PoC
// (which starts with "II*\0") still reaches the crash site verbatim.  The
// exploration is layered on top: after the straight PoC-shaped pass we also
// present a byte-swapped copy of the same input (II<->MM, and the 0x2A/0x00
// magic order flipped) so the fuzzer can drive the identical count/offset
// trust-the-field logic through the big-endian parsing branch.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void run_pipeline(const uint8_t *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), size);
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

  // --- Anchor: feed the bytes to the API exactly as the reference harness
  // does, so the recorded PoC still triggers the original crash site. ---
  run_pipeline(data, size);

  // --- Explore H2: drive the SAME container through the big-endian IFD
  // parsing branch.  We byte-swap the TIFF endianness mark and magic so that
  // a little-endian-shaped input (such as the PoC or any of the fuzzer's
  // mutations of it) is reinterpreted as big-endian, exercising the MM\0*
  // code path with file-controlled count/offset fields.                    ---
  if (size >= 8) {
    std::string swapped(reinterpret_cast<const char *>(data), size);

    const unsigned char b0 = static_cast<unsigned char>(swapped[0]);
    const unsigned char b1 = static_cast<unsigned char>(swapped[1]);

    bool is_le = (b0 == 'I' && b1 == 'I');
    bool is_be = (b0 == 'M' && b1 == 'M');

    if (is_le || is_be) {
      // Flip the byte-order mark.
      if (is_le) {
        swapped[0] = 'M';
        swapped[1] = 'M';
      } else {
        swapped[0] = 'I';
        swapped[1] = 'I';
      }

      // Flip the 2-byte magic (bytes 2..3): classic TIFF magic is 42.
      // II stores it as 2A 00, MM stores it as 00 2A.  Swap those two bytes
      // so the magic stays valid for the new endianness.
      std::swap(swapped[2], swapped[3]);

      // Byte-swap the 4-byte first-IFD offset (bytes 4..7).
      std::swap(swapped[4], swapped[7]);
      std::swap(swapped[5], swapped[6]);

      run_pipeline(reinterpret_cast<const uint8_t *>(swapped.data()),
                   swapped.size());
    } else {
      // Not a TIFF-marked input: synthesize a minimal big-endian TIFF
      // container and splice the fuzz bytes into the IFD-entry region so the
      // big-endian directory reader sees fuzzer-controlled count/offset
      // fields.
      //
      // Header (8 bytes): "MM" 00 2A  <4-byte IFD offset = 8>
      // IFD: 2-byte entry count, then 12-byte entries, then 4-byte next-IFD.
      std::string be;
      be.push_back('M');
      be.push_back('M');
      be.push_back('\x00');
      be.push_back('\x2A');
      be.push_back('\x00');
      be.push_back('\x00');
      be.push_back('\x00');
      be.push_back('\x08'); // IFD at offset 8

      // The remaining fuzz bytes (after any leading header-ish bytes) become
      // the IFD body verbatim: entry count + entries, all interpreted
      // big-endian by the reader.  Give the fuzzer the whole range.
      size_t off = 8 <= size ? 8 : size;
      be.append(reinterpret_cast<const char *>(data) + off, size - off);

      run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    }
  }

  return 0;
}