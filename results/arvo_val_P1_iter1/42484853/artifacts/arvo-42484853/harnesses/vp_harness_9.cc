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

// Note: the original reference harness contains the bug that the crash report
// points at ("innermost frame = LLVMFuzzerTestOneInput"): its interpolation
// loop iterates `i < sizeof(options)` instead of `i < sizeof(options)/sizeof(...)`,
// walking 28 iterations over a 7-element array and reading garbage `options[i]`
// out of the global/stack region (global-buffer-overflow READ of size 4 on the
// int array). We DO NOT replicate that off-by-one; instead we exercise the SAME
// parsed state through the full, correctly-bounded set of libraw decode and
// post-processing entry points to find sibling faults along those paths.
//
// EXPLORE BEFORE ANCHOR: run metadata / thumbnail / sizing queries first (these
// are covered before any crash on the vulnerable build), then drive the real
// dcraw_process / interpolation modes which is the touched call-graph region.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (mirror reference harness gate).
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR MAPPING: same bytes-to-API as the reference harness. ----
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- EXPLORE: metadata / sizing queries on the parsed object BEFORE the
  // heavy decode path, so function coverage lands even on the vulnerable build
  // where the subsequent processing may crash. These touch the same parsed
  // state that the interpolation path later consumes. ----
  {
    libraw_image_sizes_t &sizes = lib_raw.imgdata.sizes;
    libraw_iparams_t &idata = lib_raw.imgdata.idata;

    // Oracle: sizes reported by the parser must be internally consistent.
    // Any correct implementation must not claim an output image larger than
    // the raw sensor dimensions times a small bayer factor; and width/height
    // must be non-negative. A violation here is a parser-state corruption
    // sibling of the processing overflow.
    if (sizes.width > 0 && sizes.height > 0 &&
        sizes.raw_width > 0 && sizes.raw_height > 0) {
      // Active area must fit inside the raw buffer dimensions.
      if (sizes.left_margin < 0 || sizes.top_margin < 0) {
        fprintf(stderr,
                "[oracle:negative-margin] left=%d top=%d\n",
                sizes.left_margin, sizes.top_margin);
        std::abort();
      }
      // Output region origin + extent must not exceed raw region.
      long long out_right = (long long)sizes.left_margin + (long long)sizes.width;
      long long out_bottom = (long long)sizes.top_margin + (long long)sizes.height;
      if (out_right > (long long)sizes.raw_width + 64 ||
          out_bottom > (long long)sizes.raw_height + 64) {
        fprintf(stderr,
                "[oracle:visible-exceeds-raw] vis=%ux%u off=(%d,%d) raw=%ux%u\n",
                sizes.width, sizes.height, sizes.left_margin, sizes.top_margin,
                sizes.raw_width, sizes.raw_height);
        std::abort();
      }
    }

    // colors claimed by the parser gates all per-pixel color indexing in the
    // post-processing path; a value outside [1,4] would index curves/filters
    // out of bounds in convert_to_rgb and friends.
    if (idata.colors < 0 || idata.colors > 4) {
      fprintf(stderr, "[oracle:bad-colors] colors=%d\n", idata.colors);
      std::abort();
    }

    // Thumbnail decode is an independent public parser over the same buffer.
    lib_raw.unpack_thumb();
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Raw-to-image conversion (populates lib_raw.imgdata.image) — a sibling
  // entry into the processing call graph distinct from dcraw_process's full
  // pipeline.
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Drive the SAME parsed state through each interpolation mode with a
  // CORRECTLY bounded loop (the root-cause bug is the mis-bounded loop; we use
  // the proper bound so that any crash we see is a genuine sibling inside the
  // processing path, not a re-trigger of the reference harness's own off-by-one).
  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  static const size_t num_options = sizeof(options) / sizeof(options[0]);

  for (size_t i = 0; i < num_options; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    // Vary a couple of output params from the fuzzed bytes so mutations can
    // reach parameter-dependent code paths in the post-processing region.
    if (size >= 2) {
      lib_raw.output_params_ptr()->half_size = (data[0] & 1);
      lib_raw.output_params_ptr()->output_bps = (data[1] & 1) ? 16 : 8;
    }

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // Reset state for the next mode and move on; a failure in one mode
      // should not prevent probing the others.
      break;
    }

    // Exercise the memory-image builder: an output-sizing sibling of the
    // convert_to_rgb overflow already reported.
    int errcode = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
    if (img) {
      // Oracle: declared data_size must match the geometric size claimed by
      // the image header for any correct bitmap. A mismatch means the writer
      // and the sizer disagree — the exact class of bug that feeds buffer
      // overflows in the downstream consumers of this struct.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            (unsigned long long)img->width * img->height *
            img->colors * (img->bits / 8);
        if (expect != 0 && img->data_size != expect) {
          fprintf(stderr,
                  "[oracle:mem-image-size-mismatch] decl=%u geom=%llu "
                  "(%ux%u c=%u b=%u)\n",
                  img->data_size, expect, img->width, img->height,
                  img->colors, img->bits);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }

    // Re-prime the image for the next interpolation mode.
    if (i + 1 < num_options) {
      if (lib_raw.raw2image() != LIBRAW_SUCCESS) {
        break;
      }
    }
  }

  return 0;
}