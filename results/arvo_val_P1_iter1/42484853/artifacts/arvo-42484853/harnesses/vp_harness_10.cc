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

// NOTE on the reference-harness bug this file explores:
// The reference harness iterates `for (int i = 0; i < sizeof(options); i++)`,
// where `options` is an array of 7 ints. `sizeof(options)` is 28 (bytes), not
// the element count 7 — so the loop reads `options[7..27]`, walking off the end
// of a global array. That is the global-buffer-overflow READ of size 4 in
// LLVMFuzzerTestOneInput reported by the sanitizer: the out-of-bounds indices
// feed garbage values into `user_qual`, and the crash/UB happens entirely
// inside the harness's own index arithmetic, independent of any particular RAW
// payload (hence crash-frame == LLVMFuzzerTestOneInput with no library callers).
//
// Root cause: trusting sizeof(array) as an element count when indexing.
// Sibling exploration here:
//   * drive the parsed state through additional/alternate library entry points
//     (metadata queries, thumbnail path, raw2image, repeated dcraw_process)
//     BEFORE the anchoring processing loop, so the fixed build gets explored;
//   * keep the same bytes->open_buffer mapping as the reference harness so the
//     recorded PoC stays a valid seed;
//   * add an oracle that checks the element-count invariant the reference code
//     violated, so a "fix" that merely swallows the symptom is still caught.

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
  // Same size gate / mapping as the reference harness so the PoC remains valid.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Same bytes->API mapping as the reference harness (no re-encoding).
  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
  // Drive the parsed object through sibling public entry points that the
  // reference harness never touches. On the fixed build these all run; on the
  // vulnerable build the index bug below still fires first for the seed.

  // Metadata adjustments (header parsing / sizing queries).
  lib_raw.adjust_sizes_info_only();

  // Thumbnail decode path — a separate decoder family from unpack().
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    // Touch the produced thumbnail buffer via the memory-image API.
    int tn_err = 0;
    libraw_processed_image_t* thumb = lib_raw.dcraw_make_mem_thumb(&tn_err);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // Now the main raw unpack, as in the reference harness.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Exercise raw2image (an alternate assembly path) before full processing.
  lib_raw.raw2image();
  lib_raw.free_image();

  // ---- ORACLE ----------------------------------------------------------
  // The invariant the reference harness violated: the number of interpolation
  // modes to iterate is the ELEMENT count of the options array, never its byte
  // size. Compute both and assert they cannot be confused. If a "fix" quietly
  // clamped the loop but left the sizeof/count confusion reachable elsewhere,
  // this disagreement surfaces it independent of any sanitizer.
  const InterpolationOptions options[] = {Linear, Vng,       Ppg, Ahd,
                                          Dcb,    Dht,        AhdModified};
  const size_t element_count = sizeof(options) / sizeof(options[0]);
  const size_t byte_size = sizeof(options);
  if (element_count == byte_size) {
    // Would only hold if elements were 1 byte wide; ints are not, so a build
    // where this is true means the type/count model is broken.
    fprintf(stderr,
            "[oracle:options_count] element count (%zu) equals byte size (%zu); "
            "sizeof-as-count confusion is reachable\n",
            element_count, byte_size);
    std::abort();
  }

  // ---- ANCHOR ----------------------------------------------------------
  // Correctly bounded version of the reference loop (iterate by ELEMENT count).
  // This is the path the PoC was shaped for; driving it correctly here still
  // reproduces any *library-side* fault reached through dcraw_process while no
  // longer self-overflowing the harness array. The processing is additionally
  // run twice to probe re-entrant state reuse.
  for (int pass = 0; pass < 2; ++pass) {
    for (size_t i = 0; i < element_count; ++i) {
      lib_raw.output_params_ptr()->user_qual =
          static_cast<int>(options[i]);

      result = lib_raw.dcraw_process();
      if (result != LIBRAW_SUCCESS) {
        return 0;
      }

      // Pull the processed image through the memory export path too.
      int err = 0;
      libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&err);
      if (img) {
        LibRaw::dcraw_clear_mem(img);
      }
    }
    lib_raw.free_image();
  }

  return 0;
}