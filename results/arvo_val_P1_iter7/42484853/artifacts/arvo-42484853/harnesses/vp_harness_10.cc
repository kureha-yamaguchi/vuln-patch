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

// Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
// PoC remains a valid seed: pass (data, size) verbatim to open_buffer, then
// run the same decode pipeline. This is the anchor.
static int run_pipeline(const uint8_t *data, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  // NOTE: reference harness iterates `sizeof(options)` (bytes) -> 28 iterations;
  // keep the same traversal so the same code paths are exercised.
  for (int i = 0; i < (int)sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual =
        static_cast<int>(options[i % (sizeof(options) / sizeof(options[0]))]);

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

  // ---- ANCHOR: feed the PoC bytes to the API exactly as the reference does.
  // The recorded PoC is a little-endian TIFF ("II*\0"). This call replays it
  // through the same path that originally crashed.
  run_pipeline(data, size);

  // ---- EXPLORE (H2): big-endian IFD parser (MM\0* branch).
  // Build a big-endian classic-TIFF container in the harness so the fuzzer
  // starts INSIDE the byte-swapped dialect. We reuse the fuzzed bytes to drive
  // the count/offset/type fields (in big-endian order) that the swapped
  // directory reader trusts without bounding against the buffer. We do NOT
  // clamp these controlling fields -- the fuzzer owns their full range.
  if (size >= 8) {
    // Header is 8 bytes; append the fuzz bytes as the IFD + value area so that
    // mutations of the PoC populate the directory entries.
    const size_t payload_len = size;             // remainder used verbatim
    const size_t total = 8 + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (buf) {
      // Big-endian byte order mark + classic TIFF magic 42.
      buf[0] = 'M';
      buf[1] = 'M';
      buf[2] = 0x00;
      buf[3] = 0x2A;  // magic 42, big-endian

      // IFD offset = 8 (just past the header), big-endian 32-bit.
      buf[4] = 0x00;
      buf[5] = 0x00;
      buf[6] = 0x00;
      buf[7] = 0x08;

      // Splice the fuzz bytes straight after the header: these bytes become
      // the IFD entry count, the per-tag type/count fields and the per-tag
      // value/offset fields, all interpreted in big-endian order by the
      // MM-branch of the directory reader.
      memcpy(buf + 8, data, payload_len);

      run_pipeline(buf, total);

      free(buf);
    }
  }

  // ---- EXPLORE: also hand the raw fuzz bytes with their first two bytes
  // forced to 'MM' but otherwise untouched, so a PoC-shaped little-endian
  // structure gets re-interpreted by the big-endian parser (the same
  // count/offset fields now read byte-swapped).
  if (size >= 4) {
    uint8_t *buf = (uint8_t *)malloc(size);
    if (buf) {
      memcpy(buf, data, size);
      buf[0] = 'M';
      buf[1] = 'M';
      buf[2] = 0x00;
      buf[3] = 0x2A;  // ensure the MM\0* magic so the swapped branch is taken
      run_pipeline(buf, size);
      free(buf);
    }
  }

  return 0;
}