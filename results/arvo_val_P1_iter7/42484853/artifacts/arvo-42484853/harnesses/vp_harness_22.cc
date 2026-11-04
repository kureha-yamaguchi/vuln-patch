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

// H3 variant: BigTIFF directory reader (version 43 branch).
//
// The TIFF/DNG reader inside LibRaw trusts count/offset fields in an IFD entry
// without validating that the referenced data stays inside the mapped file
// buffer.  The PoC crashes on classic little-endian TIFF (II*\0).  This harness
// keeps the reference harness's EXACT byte-to-API mapping for the main input
// (the PoC seed still reaches the same crash site via open_buffer), and then,
// when the fuzzer mutates away from the PoC, ALSO drives the same bytes through
// a synthesized BigTIFF (II + magic 43, 8-byte offsets) container so the 64-bit
// directory parser is exercised with a file-controlled 64-bit count/offset.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void run_pipeline(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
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

  // ---- ANCHOR ----
  // Feed the raw bytes to open_buffer EXACTLY as the reference harness does.
  // This preserves the PoC's byte-to-API mapping so the seed reaches the crash.
  run_pipeline(reinterpret_cast<const char *>(data), size);

  // ---- EXPLORE: H3 BigTIFF (version 43, 8-byte offsets) ----
  // Build a BigTIFF container in-harness: fixed header selecting the 64-bit
  // directory parser, with the fuzzer owning the 64-bit count/value fields of a
  // single IFD entry.  This lets the fuzzer start inside the right dialect and
  // drive a file-controlled 64-bit count/offset into the BigTIFF reader without
  // having to rediscover the BigTIFF magic from the PoC.
  if (size >= 32) {
    // BigTIFF header is 16 bytes:
    //   [0..1]  II (little-endian byte order)
    //   [2..3]  43 (0x2B) BigTIFF magic
    //   [4..5]  offset byte size = 8
    //   [6..7]  constant 0
    //   [8..15] 64-bit offset to first IFD
    // First IFD:
    //   [+0..7]  64-bit entry count
    //   per entry (20 bytes): tag(2) type(2) count(8) value/offset(8)
    //   trailing 64-bit next-IFD offset

    const size_t tiff_size = 16 + 8 + 20 + 8;  // header + count + 1 entry + next
    std::string tiff;
    tiff.resize(tiff_size, 0);
    uint8_t *p = reinterpret_cast<uint8_t *>(&tiff[0]);

    // --- header ---
    p[0] = 'I';
    p[1] = 'I';
    p[2] = 0x2B;  // 43
    p[3] = 0x00;
    p[4] = 0x08;  // offset byte size = 8
    p[5] = 0x00;
    p[6] = 0x00;
    p[7] = 0x00;
    // 64-bit offset to first IFD = 16
    p[8] = 16;
    p[9] = 0;
    p[10] = 0;
    p[11] = 0;
    p[12] = 0;
    p[13] = 0;
    p[14] = 0;
    p[15] = 0;

    // --- IFD at offset 16 ---
    uint8_t *ifd = p + 16;
    // 64-bit entry count = 1
    ifd[0] = 1;
    // bytes 1..7 already zero

    uint8_t *entry = ifd + 8;
    // Carve the controlling fields from the fuzz bytes so libFuzzer owns the
    // whole range of tag / type / 64-bit count / 64-bit value-offset.
    // tag (2 bytes)
    entry[0] = data[0];
    entry[1] = data[1];
    // type (2 bytes)
    entry[2] = data[2];
    entry[3] = data[3];
    // 64-bit count (8 bytes) -- deliberately NOT clamped
    entry[4] = data[4];
    entry[5] = data[5];
    entry[6] = data[6];
    entry[7] = data[7];
    entry[8] = data[8];
    entry[9] = data[9];
    entry[10] = data[10];
    entry[11] = data[11];
    // 64-bit value/offset (8 bytes) -- deliberately NOT clamped
    entry[12] = data[12];
    entry[13] = data[13];
    entry[14] = data[14];
    entry[15] = data[15];
    entry[16] = data[16];
    entry[17] = data[17];
    entry[18] = data[18];
    entry[19] = data[19];

    // trailing 64-bit next-IFD offset (entry + 20) left as 0 -> end of chain

    run_pipeline(tiff.data(), tiff.size());
  }

  return 0;
}