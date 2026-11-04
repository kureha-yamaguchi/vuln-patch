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

// Note on the original reference harness: the loop
//   for (int i = 0; i < sizeof(options); i++)
// iterates 28 times (sizeof of a 7-element int array) over a 7-element array,
// reading options[7..27] out of bounds -- that stack/global over-read is the
// family of bug the crash report describes (an OOB READ of size 4 attributed
// to LLVMFuzzerTestOneInput itself). We do NOT re-create that harness bug;
// instead we exercise the SAME parsed-state surface (metadata query, thumbnail
// extraction, multiple interpolation modes, re-entrant use) through LibRaw's
// real public API, so the fuzzer can discover sibling faults deeper in the
// convert/interpolate/postprocess call graph reached from these entry points.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void run_one_mode(const uint8_t *data, size_t size, int qual,
                         int half_size, int four_color) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // EXPLORE BEFORE ANCHOR: touch metadata/query entry points that operate on
  // the just-parsed header state before we reach the heavy postprocess path.
  // These exercise sibling code reachable from the same parse without the
  // generic dcraw_process loop the reference harness used.
  (void)lib_raw.imgdata.idata.make;
  (void)lib_raw.imgdata.idata.model;
  (void)lib_raw.imgdata.sizes.raw_width;
  (void)lib_raw.imgdata.sizes.raw_height;
  lib_raw.adjust_sizes_info_only();

  // Try thumbnail decode path -- a distinct parser branch from the main image
  // unpack, driven off the same parsed metadata.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    (void)lib_raw.imgdata.thumbnail.tlength;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Drive the postprocess pipeline with a specific, valid interpolation mode
  // and output-geometry options. This reaches convert_to_rgb / interpolation
  // routines along a configured path, not the generic sweep.
  lib_raw.output_params_ptr()->user_qual = qual;
  lib_raw.output_params_ptr()->half_size = half_size;
  lib_raw.output_params_ptr()->four_color_rgb = four_color;
  lib_raw.output_params_ptr()->no_auto_bright = 1;

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Oracle: a successful process must yield a consistent image geometry.
  // Any correct implementation that reports success and hands back a memory
  // image must agree with its own declared dimensions/colors. A mismatch means
  // the pipeline produced a buffer inconsistent with its metadata -- a wrong
  // result that no sanitizer would flag on its own.
  int errc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
  if (img) {
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      size_t expected =
          (size_t)img->width * (size_t)img->height * (size_t)img->colors *
          ((size_t)img->bits / 8);
      if (expected != 0 && img->data_size != expected) {
        fprintf(stderr,
                "[oracle:mem_image_size] declared geometry %ux%u c=%u b=%u "
                "implies %zu bytes but data_size=%u\n",
                img->width, img->height, img->colors, img->bits, expected,
                img->data_size);
        LibRaw::dcraw_clear_mem(img);
        std::abort();
      }
    }
    LibRaw::dcraw_clear_mem(img);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (match reference harness guard).
  if (size > 15000000) {
    return 0;
  }
  if (size == 0) {
    return 0;
  }

  // Use a leading byte to select which single, valid interpolation mode this
  // run drives -- lets the fuzzer's mutations of the seed explore the distinct
  // postprocess branches one at a time rather than the buggy over-iterating
  // sweep. The PoC seed still flows through open_buffer/unpack unchanged
  // because we always pass (data, size) verbatim to open_buffer.
  static const int modes[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  int sel = data[0] % (int)(sizeof(modes) / sizeof(modes[0]));
  int qual = modes[sel];
  int half = (data[0] >> 3) & 1;
  int four = (data[0] >> 4) & 1;

  run_one_mode(data, size, qual, half, four);

  // Re-entrant use with a complementary configuration on a fresh object,
  // exercising the same parse+process graph a second time (half_size toggled).
  run_one_mode(data, size, qual, half ^ 1, four);

  return 0;
}