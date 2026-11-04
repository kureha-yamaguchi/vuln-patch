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

// Note: the reference harness had the classic bug of iterating
//   `for (int i = 0; i < sizeof(options); i++)` which walks far past the
// 7-element array, and used an uninitialized LibRaw config.  The original
// global-buffer-overflow in convert_to_rgb() and the strchr stack overflow
// are already known.  This harness explores a DIFFERENT set of call paths
// around the same parsed state: metadata queries, thumbnail extraction,
// memory-image rendering, and re-entrant unpack/process ordering — plus an
// oracle on the reported image geometry that no sanitizer checks.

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
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // --------------------------------------------------------------------
  // EXPLORE BEFORE ANCHOR: drive sibling entry points that read the same
  // parsed metadata state but take call paths the reference harness never
  // touches.  On the vulnerable build the known crash below still fires
  // first for the recorded PoC; on a fixed build these paths get explored.
  // --------------------------------------------------------------------

  // Query the parsed geometry/metadata directly.  These accessors read the
  // same structures that dcraw_process() later consumes, so a malformed
  // header surfaces here along a different path.
  libraw_image_sizes_t& sizes = lib_raw.imgdata.sizes;
  libraw_iparams_t& iparams = lib_raw.imgdata.idata;

  // ----- ORACLE: geometry invariants that any correct parse must honour.
  // These are not checked by any sanitizer; a parser that reports an active
  // area larger than the raw frame (or negative margins) has violated a
  // relation true of every correct implementation, and would feed bogus
  // bounds into the interpolation / colour-conversion code downstream.
  if (sizes.raw_width > 0 && sizes.raw_height > 0) {
    // width/height must fit inside the raw frame plus declared margins.
    if (sizes.width > sizes.raw_width + 16 ||
        sizes.height > sizes.raw_height + 16) {
      fprintf(stderr,
              "[oracle:geom] visible size (%u x %u) exceeds raw frame "
              "(%u x %u)\n",
              sizes.width, sizes.height, sizes.raw_width, sizes.raw_height);
      std::abort();
    }
    // Declared crop origin must land inside the raw frame.
    if (sizes.left_margin > sizes.raw_width ||
        sizes.top_margin > sizes.raw_height) {
      fprintf(stderr,
              "[oracle:margin] margin (%u,%u) outside raw frame (%u x %u)\n",
              sizes.left_margin, sizes.top_margin, sizes.raw_width,
              sizes.raw_height);
      std::abort();
    }
  }
  if (iparams.colors < 0 || iparams.colors > 4) {
    fprintf(stderr, "[oracle:colors] implausible color count %d\n",
            iparams.colors);
    std::abort();
  }

  // Thumbnail path: a separate decoder tree from the main raw unpack.
  // Steer into it before the anchored unpack/process.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    int tc = 0;
    // dcraw_make_mem_thumb builds an in-memory thumbnail image from the
    // parsed thumb metadata — another route that trusts header geometry.
    libraw_processed_image_t* thumb = lib_raw.dcraw_make_mem_thumb(&tc);
    if (thumb) {
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // --------------------------------------------------------------------
  // ANCHOR: reproduce the reference harness's raw-decode path, but drive
  // the interpolation modes one at a time with a FRESH, bounded iteration
  // (the reference's `i < sizeof(options)` bug is intentionally avoided so
  // that any crash found here is genuinely in the library, not the harness).
  // --------------------------------------------------------------------
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  const InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                          Dcb,    Dht, AhdModified};
  const size_t n_options = sizeof(options) / sizeof(options[0]);

  // Use the first fuzz byte to pick an interpolation mode so mutations of
  // the PoC exercise every branch of the demosaic dispatcher, then also
  // sweep them all.
  size_t start = (size > 0) ? (data[0] % n_options) : 0;

  for (size_t k = 0; k < n_options; ++k) {
    size_t i = (start + k) % n_options;
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    // Vary half_size via second fuzz byte: a different pixel-count path
    // through convert_to_rgb and the output buffer sizing.
    if (size > 1) {
      lib_raw.output_params_ptr()->half_size = (data[1] >> (i & 7)) & 1;
      lib_raw.output_params_ptr()->four_color_rgb = (data[1] >> 3) & 1;
    }

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      break;
    }

    // Render to an in-memory image: this is the consumer of the geometry
    // computed above, and reads the buffer convert_to_rgb() wrote.
    int errc = 0;
    libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&errc);
    if (img) {
      // ----- ORACLE: the emitted image buffer must be exactly as large as
      // its declared dimensions imply.  A mismatch means the renderer and
      // the geometry disagree — the precise class of bug that upstream
      // overflows in convert_to_rgb() stem from.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned long long expect =
            static_cast<unsigned long long>(img->width) * img->height *
            img->colors * (img->bits / 8);
        if (expect != img->data_size) {
          fprintf(stderr,
                  "[oracle:imgsize] declared %u x %u x %u @ %u bits = %llu "
                  "but data_size = %u\n",
                  img->width, img->height, img->colors, img->bits, expect,
                  img->data_size);
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}