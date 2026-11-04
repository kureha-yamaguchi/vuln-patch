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

// NOTE on the ORIGINAL bug (global-buffer-overflow, READ size 4):
//   The reference harness loops `for (int i = 0; i < sizeof(options); i++)`
//   over an array `options[]` of 7 ints.  `sizeof(options)` is the *byte*
//   size (28), not the element count (7).  So the loop reads options[7..27],
//   way past the end of the global/stack array -> global-buffer-overflow
//   READ of size 4 (an int) inside LLVMFuzzerTestOneInput itself.  That is
//   the crash-frame the report names: the fault is in the HARNESS loop, not
//   deep in LibRaw.  The root cause is "number of iterations derived from
//   sizeof(array) instead of the element count".
//
//   This harness therefore:
//     (1) EXPLORES first: drives several other public LibRaw entry points on
//         the parsed state (metadata accessors, thumbnail unpack, memory
//         image export, sibling output modes) BEFORE touching the demosaic
//         loop, so that on the fixed build we reach new functions.
//     (2) Keeps the SAME bytes->open_buffer mapping as the reference harness
//         so the recorded PoC remains a valid seed.
//     (3) Deliberately iterates the interpolation options correctly
//         (element count, not sizeof) so we do NOT re-trigger the known
//         convert_to_rgb overflow by the same broken-loop mechanism, but
//         still push every documented interpolation mode through
//         dcraw_process to hunt siblings in the demosaic / color pipeline.
//     (4) Adds a metamorphic / consistency oracle: image dimensions reported
//         by the library must be self-consistent across the processed image.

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

  LibRaw lib_raw;

  // SAME bytes->API mapping as the reference harness: the raw buffer, no
  // length prefix, no re-encoding.  Keeps the recorded PoC a valid seed.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // -------- EXPLORE BEFORE ANCHOR --------
  // Touch metadata accessors on the parsed-but-not-yet-unpacked state.
  // These exercise header-parsing results that the reference harness never
  // reads; cheap, side-effect-light, and reachable before the demosaic loop.
  const libraw_data_t &idata_ref = lib_raw.imgdata;
  volatile unsigned sink_w = idata_ref.sizes.raw_width;
  volatile unsigned sink_h = idata_ref.sizes.raw_height;
  (void)sink_w;
  (void)sink_h;

  // Sibling entry point: thumbnail decode path, independent of the main
  // unpack/demosaic pipeline.  Exercises a distinct parser family.
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    // dcraw_make_mem_thumb walks the thumbnail buffer we just filled.
    int thumb_err = 0;
    libraw_processed_image_t *thumb =
        lib_raw.dcraw_make_mem_thumb(&thumb_err);
    if (thumb) {
      // Oracle: a thumbnail the library claims to have produced must have a
      // positive data size, otherwise downstream consumers read OOB.
      if (thumb->data_size == 0 && thumb->type != LIBRAW_IMAGE_JPEG) {
        fprintf(stderr,
                "[oracle:thumb_zero] non-JPEG thumbnail reported zero bytes\n");
        LibRaw::dcraw_clear_mem(thumb);
        std::abort();
      }
      LibRaw::dcraw_clear_mem(thumb);
    }
  }

  // -------- ANCHOR: the main unpack + demosaic pipeline --------
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Record the dimensions the library committed to after unpack so we can
  // check the processed image stays consistent with them.
  const unsigned unpacked_w = lib_raw.imgdata.sizes.iwidth;
  const unsigned unpacked_h = lib_raw.imgdata.sizes.iheight;

  // Correctly-sized iteration: element count, NOT sizeof(array).  This is the
  // root cause the original harness got wrong; by fixing it here we avoid
  // re-finding the known overflow and instead push each legitimate mode
  // through the pipeline to flush out sibling faults.
  const InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                          Dcb,    Dht, AhdModified};
  const size_t num_options = sizeof(options) / sizeof(options[0]);

  for (size_t i = 0; i < num_options; ++i) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      // This mode failed to process this image; move on rather than bailing
      // the whole harness, so later modes still get exercised.
      continue;
    }

    // Sibling entry point exercising the color-converted output buffer that
    // convert_to_rgb (the already-known crash site) fills.  We read it back
    // through the public memory-image API and sanity-check it.
    int mem_err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&mem_err);
    if (img && mem_err == LIBRAW_SUCCESS) {
      // Metamorphic / consistency oracle: the exported image's declared byte
      // size must match width*height*colors*(bits/8).  Any correct
      // implementation guarantees this; a mismatch means the buffer the
      // pipeline produced is inconsistent with its own geometry, the exact
      // class of bug that leads to OOB reads downstream.
      if (img->type == LIBRAW_IMAGE_BITMAP) {
        unsigned bytes_per_sample = (img->bits + 7) / 8;
        unsigned long long expected =
            (unsigned long long)img->width * img->height * img->colors *
            bytes_per_sample;
        if (expected != (unsigned long long)img->data_size) {
          fprintf(stderr,
                  "[oracle:memimg_size] declared data_size %u != geometry "
                  "%llu (w=%u h=%u c=%u bits=%u) mode=%d\n",
                  img->data_size, expected, img->width, img->height,
                  img->colors, img->bits, static_cast<int>(options[i]));
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }

        // Dimensions must also stay consistent with what unpack committed to.
        if (unpacked_w != 0 && unpacked_h != 0 &&
            (img->width > unpacked_w + 64 || img->height > unpacked_h + 64)) {
          fprintf(stderr,
                  "[oracle:dim_grow] processed image grew beyond unpacked "
                  "geometry: proc=%ux%u unpacked=%ux%u mode=%d\n",
                  img->width, img->height, unpacked_w, unpacked_h,
                  static_cast<int>(options[i]));
          LibRaw::dcraw_clear_mem(img);
          std::abort();
        }
      }
      LibRaw::dcraw_clear_mem(img);
    }
  }

  return 0;
}